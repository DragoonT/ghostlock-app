#include "session/backend/cve_2026_145930/crash_dump_runner.hpp"

#include <cerrno>
#include <csignal>
#include <ctime>
#include <sys/wait.h>
#include <unistd.h>

namespace lsprivilege::session::backend::dirtywrap::crash_dump_runner {
    namespace {
        constexpr long kPollNanoseconds = 1000L * 1000L;

        [[nodiscard]] std::int64_t monotonic_milliseconds() noexcept {
            timespec now{};
            if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
            return static_cast<std::int64_t>(now.tv_sec) * 1000 +
                   static_cast<std::int64_t>(now.tv_nsec) / 1000000;
        }

        void poll_sleep() noexcept {
            timespec request{0, kPollNanoseconds};
            timespec remaining{};
            while (nanosleep(&request, &remaining) != 0 && errno == EINTR) {
                request = remaining;
            }
        }

        void kill_and_reap(pid_t pid) noexcept {
            (void) kill(pid, SIGKILL);
            int status = 0;
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
            }
        }
    } // namespace

    std::int32_t spawn_helper(
        char *const *argv, std::int32_t output_fd,
        std::int64_t &child_token) noexcept {
        child_token = 0;
        if (argv == nullptr || argv[0] == nullptr ||
            argv[0][0] == '\0' || output_fd < 0) {
            errno = EINVAL;
            return -1;
        }
        const pid_t pid = fork();
        if (pid < 0) return -1;
        if (pid == 0) {
            if (dup2(output_fd, STDOUT_FILENO) < 0) _exit(127);
            char *const empty_env[] = {nullptr};
            execve(argv[0], argv, empty_env);
            _exit(127);
        }
        child_token = static_cast<std::int64_t>(pid);
        return 0;
    }

    std::int32_t wait_helper(
        std::int64_t child_token, std::uint32_t timeout_ms) noexcept {
        if (child_token <= 0) {
            errno = EINVAL;
            return -1;
        }
        const pid_t pid = static_cast<pid_t>(child_token);
        const std::int64_t start = monotonic_milliseconds();
        const std::int64_t budget = static_cast<std::int64_t>(timeout_ms);
        for (;;) {
            int status = 0;
            const pid_t waited = waitpid(pid, &status, WNOHANG);
            if (waited == pid) {
                if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
                    return 0;
                }
                errno = EIO;
                return -1;
            }
            if (waited < 0) {
                if (errno == EINTR) continue;
                return -1;
            }
            const std::int64_t now = monotonic_milliseconds();
            if (start < 0 || now < 0 || now - start >= budget) {
                kill_and_reap(pid);
                errno = ETIMEDOUT;
                return -1;
            }
            poll_sleep();
        }
    }
} // namespace lsprivilege::session::backend::dirtywrap::crash_dump_runner
