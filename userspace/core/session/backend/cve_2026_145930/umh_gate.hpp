#ifndef LSPRIVILEGE_UMH_GATE_HPP
#define LSPRIVILEGE_UMH_GATE_HPP

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>

namespace lsprivilege::session::backend::dirtywrap {
    /* Matches the kernel module's 256-byte path fields including the trailing
     * NUL byte. */
    inline constexpr std::size_t kUmhGatePathFieldCapacity = 256;
    inline constexpr std::size_t kUmhGateMaxSetupAttempts = 32;

    enum class UmhGateError : std::uint8_t {
        Ok = 0,
        NotSetup,
        InvalidHome,
        InvalidMutexBase,
        PathTooLong,
        SetupTokenExhausted,
        SetupDirectoryFailed,
        SetupScriptFailed,
        WaitTimedOut,
        WaitFailed,
        MarkerCreateFailed,
        CleanupFailed,
    };

    /* Standalone filesystem gate for the kernel UMH forwarder. setup() claims
     * a fresh private directory under runtime_home with an exclusive mkdir,
     * retrying bounded per-run random tokens on collisions, and writes the
     * fixed executable forwarder script into it. The init hook creates its
     * one-shot mutex under init_mutex_base (a directory init can create files
     * in and shell can unlink); setup derives a unique mutex name from the
     * same token and cleanup removes it. The gate never spawns, waits for, or
     * reaps the UMH process; setup/wait/marker failures are returned as error
     * values instead. The destructor intentionally does not delete files so
     * callers can report cancel()/cleanup() failures explicitly. */
    class UmhGate final {
    public:
        UmhGate() = default;

        ~UmhGate() = default;

        UmhGate(const UmhGate &) = delete;

        UmhGate &operator=(const UmhGate &) = delete;

        UmhGate(UmhGate &&) noexcept = default;

        UmhGate &operator=(UmhGate &&) noexcept = default;

        [[nodiscard]] static std::expected<UmhGate, UmhGateError> setup(
            std::string_view runtime_home,
            std::string_view init_mutex_base);

        /* Deterministic host-test seam for the same bounded exclusive setup
         * path; production callers use setup(runtime_home, init_mutex_base). */
        [[nodiscard]] static std::expected<UmhGate, UmhGateError>
        setup_with_tokens(std::string_view runtime_home,
                          std::string_view init_mutex_base,
                          std::span<const std::uint64_t> tokens);

        [[nodiscard]] UmhGateError wait_ready(
            std::uint32_t timeout_ms) const noexcept;

        [[nodiscard]] UmhGateError wait_dispatched(
            std::uint32_t timeout_ms) const noexcept;

        [[nodiscard]] UmhGateError signal_go() const noexcept;

        [[nodiscard]] UmhGateError cancel() const noexcept;

        [[nodiscard]] UmhGateError cleanup() const noexcept;

        [[nodiscard]] const std::string &gate_dir() const noexcept {
            return gate_dir_;
        }

        [[nodiscard]] const std::string &forwarder_script_path() const noexcept {
            return forwarder_script_path_;
        }

        [[nodiscard]] const std::string &ready_path() const noexcept {
            return ready_path_;
        }

        [[nodiscard]] const std::string &go_path() const noexcept {
            return go_path_;
        }

        [[nodiscard]] const std::string &cancel_path() const noexcept {
            return cancel_path_;
        }

        [[nodiscard]] const std::string &dispatched_path() const noexcept {
            return dispatched_path_;
        }

        [[nodiscard]] const std::string &init_mutex_path() const noexcept {
            return init_mutex_path_;
        }

        [[nodiscard]] bool setup_complete() const noexcept {
            return !gate_dir_.empty();
        }

    private:
        [[nodiscard]] UmhGateError wait_for_path(
            const std::string &path, std::uint32_t timeout_ms) const noexcept;

        std::string gate_dir_{};
        std::string forwarder_script_path_{};
        std::string ready_path_{};
        std::string go_path_{};
        std::string cancel_path_{};
        std::string dispatched_path_{};
        std::string init_mutex_path_{};
    };
} // namespace lsprivilege::session::backend::dirtywrap

#endif
