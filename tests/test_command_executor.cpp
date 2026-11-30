#include "CommandExecutor.hpp"

#include <csignal>
#include <gtest/gtest.h>

namespace {

    class SignalMaskRestorer {
      public:
        explicit SignalMaskRestorer(const sigset_t &mask) : mask_(mask) {}
        ~SignalMaskRestorer() { pthread_sigmask(SIG_SETMASK, &mask_, nullptr); }

      private:
        sigset_t mask_;
    };

} // namespace

TEST(PosixCommandExecutorTest, UnblocksShutdownSignalsBeforeExec) {
    sigset_t shutdown_signals;
    sigemptyset(&shutdown_signals);
    sigaddset(&shutdown_signals, SIGINT);
    sigaddset(&shutdown_signals, SIGTERM);

    sigset_t original_mask;
    ASSERT_EQ(pthread_sigmask(SIG_BLOCK, &shutdown_signals, &original_mask), 0);
    SignalMaskRestorer restorer(original_mask);

    PosixCommandExecutor executor;
    EXPECT_EQ(executor.execute({COMMAND_EXECUTOR_SIGNAL_HELPER}), 0);
}

TEST(PosixCommandExecutorTest, TerminatesCommandThatIgnoresSigtermOnTimeout) {
    PosixCommandExecutor executor;
    const auto           started = std::chrono::steady_clock::now();
    EXPECT_EQ(executor.executeWithTimeout({COMMAND_EXECUTOR_SIGNAL_HELPER, "hang"}, std::chrono::milliseconds(100)),
              124);
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds(5));
}

TEST(PosixCommandExecutorTest, TimedCommandPreservesExitCodeAndExecFailure) {
    PosixCommandExecutor executor;
    EXPECT_EQ(executor.executeWithTimeout({COMMAND_EXECUTOR_SIGNAL_HELPER}, std::chrono::seconds(5)), 0);
    EXPECT_EQ(executor.executeWithTimeout({"/nonexistent/zeekctl"}, std::chrono::seconds(5)), 127);
}

TEST(PosixCommandExecutorTest, IsolatesOnlyTimedCommandsFromCallerProcessGroup) {
    PosixCommandExecutor           executor;
    const std::vector<std::string> args{COMMAND_EXECUTOR_SIGNAL_HELPER, "check-group", std::to_string(getpgrp())};
    // Static PCAP commands must still receive terminal signals normally.
    EXPECT_EQ(executor.execute(args), 0);
    EXPECT_EQ(executor.executeWithTimeout(args, std::chrono::seconds(5)), 1);
}
