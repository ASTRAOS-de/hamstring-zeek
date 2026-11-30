#include "KafkaRecoveryController.hpp"

#include <gtest/gtest.h>

using namespace std::chrono_literals;

class KafkaRecoveryControllerTest : public ::testing::Test {
  protected:
    KafkaRecoveryController::TimePoint now_{KafkaRecoveryController::Clock::now()};
};

TEST_F(KafkaRecoveryControllerTest, IgnoresBriefOutages) {
    KafkaRecoveryController controller(15s, 30s);

    EXPECT_EQ(controller.update(false, now_), KafkaRecoveryController::Event::OutageStarted);
    EXPECT_EQ(controller.update(true, now_ + 14s), KafkaRecoveryController::Event::TransientOutageResolved);
    EXPECT_EQ(controller.update(true, now_ + 60s), KafkaRecoveryController::Event::None);
}

TEST_F(KafkaRecoveryControllerTest, RestartsOnlyAfterStableRecovery) {
    KafkaRecoveryController controller(15s, 30s);

    EXPECT_EQ(controller.update(false, now_), KafkaRecoveryController::Event::OutageStarted);
    EXPECT_EQ(controller.update(false, now_ + 15s), KafkaRecoveryController::Event::RecoveryArmed);
    EXPECT_EQ(controller.update(true, now_ + 16s), KafkaRecoveryController::Event::StableRecoveryStarted);
    EXPECT_EQ(controller.update(true, now_ + 45s), KafkaRecoveryController::Event::None);
    EXPECT_EQ(controller.update(true, now_ + 46s), KafkaRecoveryController::Event::RestartDue);
}

TEST_F(KafkaRecoveryControllerTest, RequiresAnotherStableWindowAfterFailedRestart) {
    KafkaRecoveryController controller(15s, 30s);

    controller.update(false, now_);
    controller.update(false, now_ + 15s);
    controller.update(true, now_ + 16s);
    EXPECT_EQ(controller.update(true, now_ + 46s), KafkaRecoveryController::Event::RestartDue);

    controller.recordRestartResult(false, now_ + 46s);
    EXPECT_EQ(controller.update(true, now_ + 75s), KafkaRecoveryController::Event::None);
    EXPECT_EQ(controller.update(true, now_ + 76s), KafkaRecoveryController::Event::RestartDue);
}

TEST_F(KafkaRecoveryControllerTest, ResetsAfterSuccessfulRestartForLaterOutages) {
    KafkaRecoveryController controller(15s, 30s);

    controller.update(false, now_);
    controller.update(false, now_ + 15s);
    controller.update(true, now_ + 16s);
    controller.update(true, now_ + 46s);
    controller.recordRestartResult(true, now_ + 46s);

    EXPECT_EQ(controller.update(false, now_ + 47s), KafkaRecoveryController::Event::OutageStarted);
}

TEST_F(KafkaRecoveryControllerTest, ArmsWhenKafkaRecoversBetweenProbesAfterThreshold) {
    KafkaRecoveryController controller(15s, 30s);

    EXPECT_EQ(controller.update(false, now_), KafkaRecoveryController::Event::OutageStarted);
    EXPECT_EQ(controller.update(true, now_ + 15s), KafkaRecoveryController::Event::StableRecoveryStarted);
    EXPECT_EQ(controller.update(true, now_ + 44s), KafkaRecoveryController::Event::None);
    EXPECT_EQ(controller.update(true, now_ + 45s), KafkaRecoveryController::Event::RestartDue);
}

TEST_F(KafkaRecoveryControllerTest, RecoversUnhealthyZeekWhileKafkaRemainsReachable) {
    KafkaRecoveryController controller(15s, 30s);

    EXPECT_EQ(controller.update(true, now_), KafkaRecoveryController::Event::None);
    controller.requestRecovery(now_ + 1s);
    EXPECT_EQ(controller.update(true, now_ + 1s), KafkaRecoveryController::Event::StableRecoveryStarted);
    // Repeated failed health checks must not postpone recovery indefinitely.
    controller.requestRecovery(now_ + 20s);
    EXPECT_EQ(controller.update(true, now_ + 31s), KafkaRecoveryController::Event::RestartDue);
}

TEST_F(KafkaRecoveryControllerTest, InterruptedRecoveryRequiresNewStableWindow) {
    KafkaRecoveryController controller(15s, 30s);
    controller.requestRecovery(now_);
    controller.update(true, now_);
    controller.update(false, now_ + 20s);
    EXPECT_EQ(controller.update(true, now_ + 25s), KafkaRecoveryController::Event::StableRecoveryStarted);
    EXPECT_EQ(controller.update(true, now_ + 50s), KafkaRecoveryController::Event::None);
    EXPECT_EQ(controller.update(true, now_ + 55s), KafkaRecoveryController::Event::RestartDue);
}
