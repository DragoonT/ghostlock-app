#include "session/backend/cve_2026_145930/umh_gate.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <fcntl.h>
#include <random>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>

#if defined(_WIN32)
#include <direct.h>
#include <io.h>
#endif

namespace lsprivilege::session::backend::dirtywrap {
    namespace {
        constexpr char kForwarderScript[] =
                "#!/system/bin/sh\n"
                "ROOT_SCRIPT=\"$1\"\n"
                "GATE_DIR=\"$2\"\n"
                "if [ -z \"$ROOT_SCRIPT\" ] || [ -z \"$GATE_DIR\" ]; then\n"
                "    exit 1\n"
                "fi\n"
                "READY=\"$GATE_DIR/ready\"\n"
                "GO=\"$GATE_DIR/go\"\n"
                "CANCEL=\"$GATE_DIR/cancel\"\n"
                "DISPATCHED=\"$GATE_DIR/dispatched\"\n"
                ": > \"$READY\" || exit 2\n"
                "ATTEMPTS=600\n"
                "while [ \"$ATTEMPTS\" -gt 0 ]; do\n"
                "    if [ -e \"$GO\" ]; then\n"
                "        break\n"
                "    fi\n"
                "    sleep 0.05\n"
                "    ATTEMPTS=\"$((ATTEMPTS - 1))\"\n"
                "done\n"
                "if [ ! -e \"$GO\" ]; then\n"
                "    exit 3\n"
                "fi\n"
                "if [ -e \"$CANCEL\" ]; then\n"
                "    exit 0\n"
                "fi\n"
                ": > \"$DISPATCHED\" || exit 4\n"
                "exec /system/bin/sh \"$ROOT_SCRIPT\"\n";

        constexpr std::size_t kTokenHexLength = 16;
        constexpr char kGateNamePrefix[] = ".dirtywrap-gate-";
        constexpr char kInitMutexSuffix[] = ".init-once";

        enum class ExistsResult : std::uint8_t {
            Yes = 0,
            Missing,
            Error,
        };

        [[nodiscard]] std::string format_token(std::uint64_t token) {
            constexpr char kHex[] = "0123456789abcdef";
            std::string text(kTokenHexLength, '0');
            for (unsigned int index = 0; index < 16U; ++index) {
                const unsigned int shift = (15U - index) * 4U;
                text[index] = kHex[static_cast<std::size_t>(
                        (token >> shift) & 0xFU)];
            }
            return text;
        }

        [[nodiscard]] bool create_directory_exclusive(
            const std::string &path) noexcept {
#if defined(_WIN32)
            return ::_mkdir(path.c_str()) == 0;
#else
            return ::mkdir(path.c_str(), 0700) == 0;
#endif
        }

        [[nodiscard]] bool remove_directory(const std::string &path) noexcept {
#if defined(_WIN32)
            return ::_rmdir(path.c_str()) == 0;
#else
            return ::rmdir(path.c_str()) == 0;
#endif
        }

        [[nodiscard]] bool remove_file(const std::string &path) noexcept {
#if defined(_WIN32)
            return ::_unlink(path.c_str()) == 0;
#else
            return ::unlink(path.c_str()) == 0;
#endif
        }

        [[nodiscard]] int open_exclusive(const std::string &path,
                                         int flags) noexcept {
#if defined(_WIN32)
            return ::_open(path.c_str(), flags, 0600);
#else
            return ::open(path.c_str(), flags, 0600);
#endif
        }

        [[nodiscard]] int close_fd(int fd) noexcept {
#if defined(_WIN32)
            return ::_close(fd);
#else
            return ::close(fd);
#endif
        }

        [[nodiscard]] std::int64_t write_bytes(int fd, const char *data,
                                               std::size_t length) noexcept {
#if defined(_WIN32)
            return static_cast<std::int64_t>(
                    ::_write(fd, data, static_cast<unsigned int>(length)));
#else
            return static_cast<std::int64_t>(::write(fd, data, length));
#endif
        }

        [[nodiscard]] int exclusive_flags() noexcept {
            int flags = O_WRONLY | O_CREAT | O_EXCL;
#if defined(O_CLOEXEC)
            flags |= O_CLOEXEC;
#endif
#if defined(O_BINARY)
            flags |= O_BINARY;
#endif
            return flags;
        }

        [[nodiscard]] ExistsResult check_exists(
            const std::string &path) noexcept {
#if defined(_WIN32)
            struct _stat64i32 info{};
            if (::_stat64i32(path.c_str(), &info) == 0) {
#else
            struct stat info{};
            if (::stat(path.c_str(), &info) == 0) {
#endif
                return ExistsResult::Yes;
            }
            if (errno == ENOENT) return ExistsResult::Missing;
            return ExistsResult::Error;
        }

        [[nodiscard]] UmhGateError write_forwarder_script(
            const std::string &path) noexcept {
#if defined(_WIN32)
            const int flags = exclusive_flags();
            const int fd = ::_open(path.c_str(), flags | _O_BINARY, 0700);
#else
            const int fd = ::open(path.c_str(), exclusive_flags(), 0700);
#endif
            if (fd < 0) {
                return UmhGateError::SetupScriptFailed;
            }
            const std::size_t total = sizeof(kForwarderScript) - 1;
            std::size_t offset = 0;
            while (offset < total) {
                const std::int64_t written = write_bytes(
                        fd, kForwarderScript + offset, total - offset);
                if (written < 0) {
                    if (errno == EINTR) continue;
                    (void) close_fd(fd);
                    (void) remove_file(path);
                    return UmhGateError::SetupScriptFailed;
                }
                if (written == 0) {
                    (void) close_fd(fd);
                    (void) remove_file(path);
                    return UmhGateError::SetupScriptFailed;
                }
                offset += static_cast<std::size_t>(written);
            }
            if (close_fd(fd) != 0) {
                (void) remove_file(path);
                return UmhGateError::SetupScriptFailed;
            }
            return UmhGateError::Ok;
        }

        [[nodiscard]] UmhGateError create_marker(
            const std::string &path) noexcept {
            const int fd = open_exclusive(path, exclusive_flags());
            if (fd < 0) {
                return errno == EEXIST ? UmhGateError::Ok
                                       : UmhGateError::MarkerCreateFailed;
            }
            if (close_fd(fd) != 0) {
                return UmhGateError::MarkerCreateFailed;
            }
            return UmhGateError::Ok;
        }
    } // namespace

    std::expected<UmhGate, UmhGateError> UmhGate::setup(
        std::string_view runtime_home,
        std::string_view init_mutex_base) {
        std::random_device device;
        std::uint64_t seed =
                (static_cast<std::uint64_t>(device()) << 32U) ^
                static_cast<std::uint64_t>(device());
        seed ^= static_cast<std::uint64_t>(
                std::chrono::steady_clock::now().time_since_epoch().count());
        std::mt19937_64 generator(seed);
        std::array<std::uint64_t, kUmhGateMaxSetupAttempts> tokens{};
        for (std::uint64_t &token : tokens) {
            token = generator();
        }
        return setup_with_tokens(runtime_home, init_mutex_base, tokens);
    }

    std::expected<UmhGate, UmhGateError> UmhGate::setup_with_tokens(
        std::string_view runtime_home,
        std::string_view init_mutex_base,
        std::span<const std::uint64_t> tokens) {
        if (runtime_home.empty() ||
            runtime_home.find('\0') != std::string_view::npos) {
            return std::unexpected(UmhGateError::InvalidHome);
        }
        if (init_mutex_base.empty() ||
            init_mutex_base.find('\0') != std::string_view::npos) {
            return std::unexpected(UmhGateError::InvalidMutexBase);
        }
        std::string home(runtime_home);
        while (home.size() > 1 && home.back() == '/') {
            home.pop_back();
        }
        std::string prefix = std::move(home);
        if (prefix.back() != '/') prefix.push_back('/');
        prefix.append(kGateNamePrefix, sizeof(kGateNamePrefix) - 1);
        std::string mutex_base(init_mutex_base);
        while (mutex_base.size() > 1 && mutex_base.back() == '/') {
            mutex_base.pop_back();
        }
        if (mutex_base.back() != '/') mutex_base.push_back('/');

        const std::string probe_dir =
                prefix + std::string(kTokenHexLength, '0');
        const std::string probe_script = probe_dir + "/forwarder.sh";
        if (probe_dir.size() >= kUmhGatePathFieldCapacity ||
            probe_script.size() >= kUmhGatePathFieldCapacity) {
            return std::unexpected(UmhGateError::PathTooLong);
        }
        if (tokens.empty()) {
            return std::unexpected(UmhGateError::SetupTokenExhausted);
        }

        const std::size_t attempts =
                std::min(tokens.size(), kUmhGateMaxSetupAttempts);
        for (std::size_t attempt = 0; attempt < attempts; ++attempt) {
            const std::string token_hex = format_token(tokens[attempt]);
            std::string gate_dir = prefix + token_hex;
            if (!create_directory_exclusive(gate_dir)) {
                if (errno == EEXIST) continue;
                return std::unexpected(UmhGateError::SetupDirectoryFailed);
            }
            std::string script_path = gate_dir + "/forwarder.sh";
            const UmhGateError script_status =
                    write_forwarder_script(script_path);
            if (script_status != UmhGateError::Ok) {
                (void) remove_directory(gate_dir);
                return std::unexpected(script_status);
            }
            std::string mutex_path = mutex_base;
            mutex_path.append(kGateNamePrefix, sizeof(kGateNamePrefix) - 1);
            mutex_path += token_hex;
            mutex_path.append(kInitMutexSuffix, sizeof(kInitMutexSuffix) - 1);
            UmhGate gate;
            gate.gate_dir_ = std::move(gate_dir);
            gate.forwarder_script_path_ = std::move(script_path);
            gate.ready_path_ = gate.gate_dir_ + "/ready";
            gate.go_path_ = gate.gate_dir_ + "/go";
            gate.cancel_path_ = gate.gate_dir_ + "/cancel";
            gate.dispatched_path_ = gate.gate_dir_ + "/dispatched";
            gate.init_mutex_path_ = std::move(mutex_path);
            return gate;
        }
        return std::unexpected(UmhGateError::SetupTokenExhausted);
    }

    UmhGateError UmhGate::wait_for_path(
        const std::string &path, std::uint32_t timeout_ms) const noexcept {
        if (!setup_complete()) return UmhGateError::NotSetup;
        constexpr auto kPollInterval = std::chrono::milliseconds(10);
        const auto deadline =
                std::chrono::steady_clock::now() +
                std::chrono::milliseconds(timeout_ms);
        for (;;) {
            switch (check_exists(path)) {
                case ExistsResult::Yes:
                    return UmhGateError::Ok;
                case ExistsResult::Error:
                    return UmhGateError::WaitFailed;
                case ExistsResult::Missing:
                    break;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return UmhGateError::WaitTimedOut;
            auto remaining = deadline - now;
            if (remaining > kPollInterval) remaining = kPollInterval;
            std::this_thread::sleep_for(remaining);
        }
    }

    UmhGateError UmhGate::wait_ready(std::uint32_t timeout_ms) const noexcept {
        return wait_for_path(ready_path_, timeout_ms);
    }

    UmhGateError UmhGate::wait_dispatched(
        std::uint32_t timeout_ms) const noexcept {
        return wait_for_path(dispatched_path_, timeout_ms);
    }

    UmhGateError UmhGate::signal_go() const noexcept {
        if (!setup_complete()) return UmhGateError::NotSetup;
        return create_marker(go_path_);
    }

    UmhGateError UmhGate::cancel() const noexcept {
        if (!setup_complete()) return UmhGateError::NotSetup;
        const UmhGateError cancel_status = create_marker(cancel_path_);
        if (cancel_status != UmhGateError::Ok) return cancel_status;
        return create_marker(go_path_);
    }

    UmhGateError UmhGate::cleanup() const noexcept {
        if (!setup_complete()) return UmhGateError::NotSetup;
        bool ok = true;
        const std::array<const std::string *, 6> files{
                &ready_path_, &go_path_, &cancel_path_,
                &dispatched_path_, &forwarder_script_path_,
                &init_mutex_path_};
        for (const std::string *path : files) {
            if (remove_file(*path)) continue;
            if (errno != ENOENT) ok = false;
        }
        if (!remove_directory(gate_dir_) && errno != ENOENT) ok = false;
        return ok ? UmhGateError::Ok : UmhGateError::CleanupFailed;
    }
} // namespace lsprivilege::session::backend::dirtywrap
