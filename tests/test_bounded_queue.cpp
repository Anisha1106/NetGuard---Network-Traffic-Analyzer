#include <gtest/gtest.h>
#include "netguard/pipeline/bounded_queue.hpp"
#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

using namespace netguard;

TEST(BoundedQueueTest, BasicPushPopAndTryOps) {
    BoundedQueue<int> q(2);
    EXPECT_TRUE(q.empty());
    EXPECT_EQ(q.size(), 0U);
    EXPECT_EQ(q.capacity(), 2U);

    int val = 0;
    EXPECT_FALSE(q.try_pop(val));

    EXPECT_TRUE(q.push(10));
    EXPECT_TRUE(q.try_push(20));
    EXPECT_FALSE(q.try_push(30)); // Queue is full
    EXPECT_EQ(q.size(), 2U);

    EXPECT_TRUE(q.pop(val));
    EXPECT_EQ(val, 10);
    EXPECT_TRUE(q.try_pop(val));
    EXPECT_EQ(val, 20);
    EXPECT_FALSE(q.try_pop(val));
    EXPECT_TRUE(q.empty());
}

TEST(BoundedQueueTest, ConcurrentPushPop) {
    constexpr size_t NUM_PRODUCERS = 4;
    constexpr size_t NUM_CONSUMERS = 4;
    constexpr size_t ITEMS_PER_PRODUCER = 5000;

    BoundedQueue<int> q(100);
    std::atomic<uint64_t> total_pushed{0};
    std::atomic<uint64_t> total_popped{0};

    std::vector<std::thread> producers;
    std::vector<std::thread> consumers;

    for (size_t i = 0; i < NUM_PRODUCERS; ++i) {
        producers.emplace_back([&q, &total_pushed]() {
            for (size_t k = 0; k < ITEMS_PER_PRODUCER; ++k) {
                if (q.push(1)) {
                    total_pushed++;
                }
            }
        });
    }

    for (size_t i = 0; i < NUM_CONSUMERS; ++i) {
        consumers.emplace_back([&q, &total_popped]() {
            int val = 0;
            while (q.pop(val)) {
                total_popped++;
            }
        });
    }

    for (auto& t : producers)
        t.join();
    q.stop();
    for (auto& t : consumers)
        t.join();

    EXPECT_EQ(total_pushed.load(), NUM_PRODUCERS * ITEMS_PER_PRODUCER);
    EXPECT_EQ(total_popped.load(), total_pushed.load());
}

TEST(BoundedQueueTest, StopUnblocksBlockedProducerAndConsumer) {
    // 1. Blocked producer on full queue unblocks and returns false
    {
        BoundedQueue<int> q(2);
        EXPECT_TRUE(q.push(1));
        EXPECT_TRUE(q.push(2));

        std::atomic<bool> push_result{true};
        std::atomic<bool> finished{false};
        std::thread producer([&]() {
            push_result = q.push(3);
            finished = true;
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        EXPECT_FALSE(finished.load());

        q.stop();
        producer.join();
        EXPECT_TRUE(finished.load());
        EXPECT_FALSE(push_result.load());
    }

    // 2. Blocked consumer on empty queue unblocks and returns false
    {
        BoundedQueue<int> q(2);
        std::atomic<bool> pop_result{true};
        std::atomic<bool> finished{false};
        std::thread consumer([&]() {
            int val = 0;
            pop_result = q.pop(val);
            finished = true;
        });

        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        EXPECT_FALSE(finished.load());

        q.stop();
        consumer.join();
        EXPECT_TRUE(finished.load());
        EXPECT_FALSE(pop_result.load());
    }
}

TEST(BoundedQueueTest, BatchPushPopAndDrainOnStop) {
    BoundedQueue<int> q(16);
    std::vector<int> in = {1, 2, 3, 4, 5};
    EXPECT_EQ(q.push_batch(in), 5U);
    EXPECT_EQ(q.size(), 5U);

    std::vector<int> out;
    ASSERT_TRUE(q.pop_batch(out, 3));
    EXPECT_EQ(out, (std::vector<int>{1, 2, 3}));

    q.stop();
    // Remaining items must still drain cleanly before returning false
    ASSERT_TRUE(q.pop_batch(out, 10));
    EXPECT_EQ(out, (std::vector<int>{4, 5}));
    EXPECT_FALSE(q.pop_batch(out, 10));
}
