#ifndef LSPRIVILEGE_CRASH_DUMP_RUNNER_HPP
#define LSPRIVILEGE_CRASH_DUMP_RUNNER_HPP

#include <cstdint>

namespace lsprivilege::session::backend::dirtywrap::crash_dump_runner {
    /* Link-time helper-runner seam. Production uses fork/dup2/execve and
     * waitpid/kill; host tests link a scripted fake instead. argv is
     * null-terminated and has the fixed shape {helper, offset, target, length,
     * mode}. spawn_helper duplicates output_fd onto child stdout and returns 0
     * with a child token or -1 with errno. wait_helper polls with bounded
     * WNOHANG checks up to timeout_ms, kills and reaps only child_token on
     * timeout, reaps on every completion path, and returns 0 only for exit
     * status 0; otherwise -1 with errno (ETIMEDOUT on timeout). */
    [[nodiscard]] std::int32_t spawn_helper(
        char *const *argv, std::int32_t output_fd,
        std::int64_t &child_token) noexcept;

    [[nodiscard]] std::int32_t wait_helper(
        std::int64_t child_token, std::uint32_t timeout_ms) noexcept;
} // namespace lsprivilege::session::backend::dirtywrap::crash_dump_runner

#endif
