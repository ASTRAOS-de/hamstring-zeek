# Run with the patched Kafka plugin. A delivery timeout must exit nonzero,
# allowing the supervisor to restart the failed logger or worker.
@load packages/zeek-kafka

module KafkaRecoverySmoke;

export {
    redef enum Log::ID += { LOG };
    type Info: record { message: string &log; };
    const message_count: count = 1 &redef;
}

redef exit_only_after_terminate = T;
redef Kafka::kafka_conf = table(
    ["metadata.broker.list"] = "127.0.0.1:1",
    ["message.timeout.ms"] = "1000"
);

event smoke_timeout()
    {
    # Exit normally if the failure was swallowed. The runner rejects this.
    terminate();
    }

event zeek_init()
    {
    Log::create_stream(LOG, [$columns=Info, $path="kafka-recovery-smoke"]);
    Log::add_filter(LOG, [$name="kafka", $writer=Log::WRITER_KAFKAWRITER,
                          $path="kafka-recovery-smoke"]);
    local i: count = 0;
    while ( i < message_count )
        {
        Log::write(LOG, [$message="delivery probe"]);
        ++i;
        }
    schedule 8sec { smoke_timeout() };
    }
