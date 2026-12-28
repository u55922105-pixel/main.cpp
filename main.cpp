#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <cstdint>
#include <thread>
#include <chrono>

namespace {
    constexpr std::uintptr_t kHookAddr   = 0x0051565C;
    constexpr std::uintptr_t kPlayerPed  = 0x00B6F5F0;
    constexpr std::size_t    kPatchSize  = 5; // 5 байт под относительный jmp

    std::uintptr_t   g_return_addr = 0;
    std::uint8_t     g_stolen_bytes[kPatchSize]{};
    std::atomic_bool g_busy{ false };

    void __cdecl on_camera_hook(std::uint32_t eax_val, std::uint32_t esi_val, std::uint32_t ebp_val) {
        auto* old_mode_ptr = reinterpret_cast<const std::uint8_t*>(eax_val + esi_val + 0x180);
        if (!old_mode_ptr) return;

        const std::uint8_t old_mode = *old_mode_ptr;
        const std::uint8_t mode     = static_cast<std::uint8_t>(ebp_val & 0xFF);

        if (old_mode == 53 && mode != 53) {
            bool expected = false;
            if (!g_busy.compare_exchange_strong(expected, true)) return;

            std::thread([] {
                std::this_thread::sleep_for(std::chrono::milliseconds(75));

                auto ped = *reinterpret_cast<std::uintptr_t*>(kPlayerPed);
                if (ped) {
                    auto data = *reinterpret_cast<std::uintptr_t*>(ped + 0x480);
                    if (data) {
                        *reinterpret_cast<volatile bool*>(data + 0x84) = true;
                        std::this_thread::sleep_for(std::chrono::milliseconds(20));

                        ped = *reinterpret_cast<std::uintptr_t*>(kPlayerPed);
                        if (ped) {
                            data = *reinterpret_cast<std::uintptr_t*>(ped + 0x480);
                            if (data) {
                                *reinterpret_cast<volatile bool*>(data + 0x84) = false;
                            }
                        }
                    }
                }
                g_busy.store(false);
            }).detach();
        }
    }

    // Голый переходник: сохраняем регистры, зовём C++ обработчик, восстанавливаем регистры
    __declspec(naked) void hook_trampoline() {
        __asm {
            pushad
            pushfd

            push ebp
            push esi
            push eax
            call on_camera_hook
            add esp, 12

            popfd
            popad

            // Возврат на оригинальную инструкцию (для теста; если по адресу 0x0051565C
            // затёртая инструкция не 5 байт, её нужно будет продублировать в трамплин)
            jmp [g_return_addr]
        }
    }

    bool install_hook() {
        DWORD old_protect = 0;
        auto* target = reinterpret_cast<std::uint8_t*>(kHookAddr);

        if (!VirtualProtect(target, kPatchSize, PAGE_EXECUTE_READWRITE, &old_protect))
            return false;

        for (std::size_t i = 0; i < kPatchSize; ++i)
            g_stolen_bytes[i] = target[i];

        g_return_addr = kHookAddr + kPatchSize;

        // Относительный JMP (0xE9) на hook_trampoline
        target[0] = 0xE9;
        *reinterpret_cast<std::int32_t*>(target + 1) =
            static_cast<std::int32_t>(reinterpret_cast<std::uintptr_t>(hook_trampoline) - (kHookAddr + 5));

        VirtualProtect(target, kPatchSize, old_protect, &old_protect);
        return true;
    }

    void remove_hook() {
        DWORD old_protect = 0;
        auto* target = reinterpret_cast<std::uint8_t*>(kHookAddr);
        if (!VirtualProtect(target, kPatchSize, PAGE_EXECUTE_READWRITE, &old_protect))
            return;

        for (std::size_t i = 0; i < kPatchSize; ++i)
            target[i] = g_stolen_bytes[i];

        VirtualProtect(target, kPatchSize, old_protect, &old_protect);
    }
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        install_hook();
    } else if (reason == DLL_PROCESS_DETACH) {
        remove_hook();
    }
    return TRUE;
}
