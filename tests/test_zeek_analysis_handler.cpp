#include "CommandExecutor.hpp"
#include "ZeekAnalysisHandler.hpp"

#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <mutex>

namespace fs = std::filesystem;

/// Mock command executor that records all executed commands without running them.
class MockCommandExecutor : public ICommandExecutor {
  public:
    int execute(const std::vector<std::string> &args) const override {
        std::lock_guard<std::mutex> lock(mutex_);
        recorded_calls_.push_back(args);
        return exit_code_;
    }

    /// Set the exit code that execute() will return.
    void setExitCode(int code) { exit_code_ = code; }

    /// Get all recorded command calls (thread-safe snapshot).
    std::vector<std::vector<std::string>> getRecordedCalls() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return recorded_calls_;
    }

  private:
    mutable std::mutex                            mutex_;
    mutable std::vector<std::vector<std::string>> recorded_calls_;
    int                                           exit_code_{0};
};

class ZeekAnalysisHandlerTest : public ::testing::Test {
  protected:
    void SetUp() override {
        mock_executor_ = std::make_shared<MockCommandExecutor>();

        test_dir_         = fs::temp_directory_path() / "zeek_analysis_test_XXXXXX";
        std::string tpath = test_dir_.string();
        char       *dt    = mkdtemp(tpath.data());
        test_dir_         = fs::path(dt);
    }

    void TearDown() override { fs::remove_all(test_dir_); }

    std::shared_ptr<MockCommandExecutor> mock_executor_;
    fs::path                             test_dir_;
};

TEST_F(ZeekAnalysisHandlerTest, Initialization) {
    ZeekAnalysisHandler handler("/mock/config.zeek", "/mock/logs", mock_executor_, "/tmp/test.pcap");
    SUCCEED();
}

TEST_F(ZeekAnalysisHandlerTest, StaticAnalysisWithPcapFile) {
    // Create a test pcap file
    fs::path pcap = test_dir_ / "capture.pcap";
    std::ofstream(pcap) << "dummy";

    ZeekAnalysisHandler handler("/mock/config.zeek", "/mock/logs", mock_executor_, pcap);
    handler.startAnalysis(AnalysisMode::Static);

    auto calls = mock_executor_->getRecordedCalls();
    ASSERT_EQ(calls.size(), 1);
    EXPECT_EQ(calls[0][0], "zeek");
    EXPECT_EQ(calls[0][1], "-C");
    EXPECT_EQ(calls[0][2], "-r");
    EXPECT_EQ(calls[0][3], pcap.string());
    EXPECT_EQ(calls[0][4], "/mock/config.zeek");
}

TEST_F(ZeekAnalysisHandlerTest, StaticAnalysisDiscoversPcapFiles) {
    // Create multiple pcap files in the static files dir
    setenv("STATIC_FILES_DIR", test_dir_.c_str(), 1);
    std::ofstream(test_dir_ / "a.pcap") << "dummy";
    std::ofstream(test_dir_ / "b.pcap") << "dummy";
    std::ofstream(test_dir_ / "c.txt") << "not a pcap";

    ZeekAnalysisHandler handler("/mock/config.zeek", "/mock/logs", mock_executor_);
    handler.startAnalysis(AnalysisMode::Static);

    auto calls = mock_executor_->getRecordedCalls();
    EXPECT_EQ(calls.size(), 2); // a.pcap and b.pcap, not c.txt

    unsetenv("STATIC_FILES_DIR");
}

TEST_F(ZeekAnalysisHandlerTest, StaticAnalysisHandlesFailedCommand) {
    mock_executor_->setExitCode(1);

    fs::path pcap = test_dir_ / "fail.pcap";
    std::ofstream(pcap) << "dummy";

    ZeekAnalysisHandler handler("/mock/config.zeek", "/mock/logs", mock_executor_, pcap);
    // Should not throw — errors are logged
    EXPECT_NO_THROW(handler.startAnalysis(AnalysisMode::Static));

    auto calls = mock_executor_->getRecordedCalls();
    EXPECT_EQ(calls.size(), 1);
}

namespace {

    class NetworkCommandExecutor : public ICommandExecutor {
      public:
        explicit NetworkCommandExecutor(bool fail_health) : owner_(pthread_self()), fail_health_(fail_health) {}

        int execute(const std::vector<std::string> &args) const override {
            commands.push_back(args.at(1));
            if (args.at(1) == "deploy") {
                ++deploys;
                if (fail_health_ && deploys == 2) {
                    return 1;
                }
                if (fail_health_ && deploys == 3) {
                    pthread_kill(owner_, SIGTERM);
                }
            }
            if (args.at(1) == "start") {
                ++checks;
                if (!fail_health_ || checks >= 8) {
                    pthread_kill(owner_, SIGTERM);
                }
                return fail_health_ ? 1 : 0;
            }
            return 0;
        }

        int executeWithTimeout(const std::vector<std::string> &args, std::chrono::milliseconds timeout) const override {
            timeouts.push_back(timeout);
            return execute(args);
        }

        mutable std::vector<std::string>               commands;
        mutable std::vector<std::chrono::milliseconds> timeouts;
        mutable int                                    deploys{0};
        mutable int                                    checks{0};

      private:
        pthread_t owner_;
        bool      fail_health_;
    };

    class NetworkTestSettings {
      public:
        NetworkTestSettings() {
            pthread_sigmask(SIG_BLOCK, nullptr, &original_mask_);
            for (const auto *key : keys_) {
                const char *value = std::getenv(key);
                original_values_.push_back(value ? std::optional<std::string>(value) : std::nullopt);
                setenv(key, "1", 1);
            }
        }
        ~NetworkTestSettings() {
            pthread_sigmask(SIG_SETMASK, &original_mask_, nullptr);
            for (size_t i = 0; i < keys_.size(); ++i) {
                if (original_values_[i]) {
                    setenv(keys_[i], original_values_[i]->c_str(), 1);
                } else {
                    unsetenv(keys_[i]);
                }
            }
        }

      private:
        sigset_t                                original_mask_;
        std::vector<const char *>               keys_{"HAMSTRING_ZEEK_KAFKA_WAIT_INTERVAL_SECONDS",
                                                      "HAMSTRING_ZEEK_KAFKA_RECOVERY_STABILITY_SECONDS"};
        std::vector<std::optional<std::string>> original_values_;
    };

} // namespace

TEST_F(ZeekAnalysisHandlerTest, SupervisesZeekWithoutKafkaOutageAndStopsOnSignal) {
    NetworkTestSettings settings;
    auto                executor = std::make_shared<NetworkCommandExecutor>(false);
    ZeekAnalysisHandler handler("/mock/config.zeek", "/mock/logs", executor);

    handler.startAnalysis(AnalysisMode::Network);

    EXPECT_EQ(executor->commands, (std::vector<std::string>{"deploy", "start", "stop"}));
    ASSERT_EQ(executor->timeouts.size(), executor->commands.size());
    for (auto timeout : executor->timeouts) {
        EXPECT_GT(timeout.count(), 0);
    }
}

TEST_F(ZeekAnalysisHandlerTest, RetriesFailedRecycleWhileKafkaRemainsReachable) {
    NetworkTestSettings settings;
    auto                executor = std::make_shared<NetworkCommandExecutor>(true);
    ZeekAnalysisHandler handler("/mock/config.zeek", "/mock/logs", executor);

    handler.startAnalysis(AnalysisMode::Network);

    EXPECT_EQ(executor->deploys, 3);
    EXPECT_GE(executor->checks, 3);
    EXPECT_EQ(executor->commands.back(), "stop");
}

TEST_F(ZeekAnalysisHandlerTest, FailedInitialDeployIsNotReportedAsSuccessfulExit) {
    mock_executor_->setExitCode(1);
    ZeekAnalysisHandler handler("/mock/config.zeek", "/mock/logs", mock_executor_);
    EXPECT_THROW(handler.startAnalysis(AnalysisMode::Network), std::runtime_error);
}
