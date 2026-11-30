#pragma once

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <spdlog/spdlog.h>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

/// Abstract interface for executing system commands.
/// Enables dependency injection for unit testing.
class ICommandExecutor {
  public:
    virtual ~ICommandExecutor() = default;

    /// Execute a command with the given arguments.
    /// @param args  The command and its arguments (args[0] is the executable).
    /// @return The exit code of the process (0 on success).
    virtual int execute(const std::vector<std::string> &args) const = 0;

    virtual int executeWithTimeout(const std::vector<std::string> &args, std::chrono::milliseconds timeout) const {
        return execute(args);
    }
};

/// Default implementation that uses POSIX fork/execvp/waitpid.
/// This replaces all std::system() calls, avoiding shell injection
/// and providing proper process management.
class PosixCommandExecutor : public ICommandExecutor {
  public:
    int execute(const std::vector<std::string> &args) const override {
        return executeWithTimeout(args, std::chrono::milliseconds::zero());
    }

    int executeWithTimeout(const std::vector<std::string> &args, std::chrono::milliseconds timeout) const override {
        if (args.empty()) {
            throw std::invalid_argument("Cannot execute empty command");
        }

        // Build the C-style argv array required by execvp
        std::vector<char *> argv;
        argv.reserve(args.size() + 1);
        for (const auto &arg : args) {
            argv.push_back(const_cast<char *>(arg.c_str()));
        }
        argv.push_back(nullptr);

        pid_t pid = fork();
        if (pid < 0) {
            throw std::runtime_error(std::string("fork() failed: ") + std::strerror(errno));
        }

        if (pid == 0) {
            // Keep zeekctl and its helper commands in a group we can terminate
            // together if the command stops responding.
            if (timeout.count() > 0 && setpgid(0, 0) != 0) {
                _exit(127);
            }
            // The live-analysis monitor inherits the signal mask used by
            // sigwait(). Do not pass blocked shutdown signals to zeekctl or
            // to the Zeek workers it starts.
            sigset_t shutdown_signals;
            sigemptyset(&shutdown_signals);
            sigaddset(&shutdown_signals, SIGINT);
            sigaddset(&shutdown_signals, SIGTERM);
            if (pthread_sigmask(SIG_UNBLOCK, &shutdown_signals, nullptr) != 0) {
                _exit(127);
            }

            // Child process — replace with the target command
            execvp(argv[0], argv.data());
            // execvp only returns on failure
            _exit(127);
        }

        // Close the race with the child's setpgid() before enforcing a timeout.
        if (timeout.count() > 0) {
            setpgid(pid, pid);
        }
        int        status   = 0;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (true) {
            const auto result = waitpid(pid, &status, timeout.count() > 0 ? WNOHANG : 0);
            if (result == pid) {
                break;
            }
            if (result < 0) {
                if (errno == EINTR) {
                    continue;
                }
                throw std::runtime_error(std::string("waitpid() failed: ") + std::strerror(errno));
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                spdlog::error("Command '{}' timed out after {} ms; terminating its process group.", args[0],
                              timeout.count());
                kill(-pid, SIGTERM);
                // Bound shutdown even if a helper ignores SIGTERM. Do not reap
                // the leader until after killing the group, avoiding PID reuse.
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                kill(-pid, SIGKILL);
                while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
                }
                return 124;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }

        if (WIFEXITED(status)) {
            return WEXITSTATUS(status);
        }
        if (WIFSIGNALED(status)) {
            spdlog::warn("Command '{}' killed by signal {}", args[0], WTERMSIG(status));
            return 128 + WTERMSIG(status);
        }

        return -1;
    }
};
