// SPDX-License-Identifier: LGPL-2.1-only

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>

#include <common/allocator.h>
#include <common/subr.h>
#include <common/timer.h>

// Far from 0, where a new wheel puts its last run
#define TEST_NOW (1000 * GT_NSEC_PER_SEC)

struct test_timer {
	struct gt_timer tt_timer;
	struct gt_timer_wheel *tt_wheel;
	int tt_n_calls;
	// Sets the timer to 0 again from the call
	u8 tt_rearm;
};

static struct gt_timer_wheel test_wheel;
static struct gt_timer_wheel test_wheel2;

static void
test_timer_call(struct gt_timer *timer)
{
	struct test_timer *t;

	t = container_of(timer, struct test_timer, tt_timer);
	t->tt_n_calls++;
	if (t->tt_rearm) {
		gt_timer_set(t->tt_wheel, &t->tt_timer, 0);
	}
}

static void
test_timer_init(struct test_timer *t, struct gt_timer_wheel *tmw)
{
	gt_timer_init(&t->tt_timer);
	t->tt_wheel = tmw;
	t->tt_n_calls = 0;
	t->tt_rearm = 0;
}

static int
setup(void **state)
{
	struct gt_allocator *alloc;

	alloc = gt_get_user_allocator();
	assert_int_equal(gt_timer_wheel_init(&test_wheel, alloc, TEST_NOW), 0);
	assert_int_equal(gt_timer_wheel_init(&test_wheel2, alloc, TEST_NOW), 0);
	// The rings move on from here
	gt_timer_wheel_run(&test_wheel, TEST_NOW, test_timer_call);
	gt_timer_wheel_run(&test_wheel2, TEST_NOW, test_timer_call);
	return 0;
}

// A timer left on a wheel fails the test, rather than the assert in deinit
static int
teardown(void **state)
{
	struct gt_allocator *alloc;

	assert_true(gt_timer_wheel_is_empty(&test_wheel));
	assert_true(gt_timer_wheel_is_empty(&test_wheel2));
	alloc = gt_get_user_allocator();
	gt_timer_wheel_deinit(&test_wheel, alloc);
	gt_timer_wheel_deinit(&test_wheel2, alloc);
	return 0;
}

static void
test_timer(void **state)
{
	struct test_timer t;

	test_timer_init(&t, &test_wheel);
	gt_timer_set(&test_wheel, &t.tt_timer, GT_NSEC_PER_SEC);
	assert_true(gt_timer_is_running(&t.tt_timer));
	assert_int_equal(gt_timer_wheel_timeout(&test_wheel),
			 GT_TIMER_EXPIRE_MIN);

	gt_timer_wheel_run(&test_wheel, TEST_NOW + GT_NSEC_PER_SEC / 2,
			   test_timer_call);
	assert_int_equal(t.tt_n_calls, 0);

	gt_timer_wheel_run(&test_wheel, TEST_NOW + 2 * GT_NSEC_PER_SEC,
			   test_timer_call);
	assert_int_equal(t.tt_n_calls, 1);
	assert_false(gt_timer_is_running(&t.tt_timer));
}

// Waits for the next tick of the rings, unlike a zero timer
static void
test_short_timer(void **state)
{
	struct test_timer t;

	test_timer_init(&t, &test_wheel);
	gt_timer_set(&test_wheel, &t.tt_timer, 1);
	assert_true(gt_timer_is_running(&t.tt_timer));
	assert_int_equal(gt_timer_wheel_timeout(&test_wheel),
			 GT_TIMER_EXPIRE_MIN);

	gt_timer_wheel_run(&test_wheel, TEST_NOW + 1, test_timer_call);
	assert_int_equal(t.tt_n_calls, 0);

	gt_timer_wheel_run(&test_wheel, TEST_NOW + GT_TIMER_EXPIRE_MIN,
			   test_timer_call);
	assert_int_equal(t.tt_n_calls, 1);
	assert_false(gt_timer_is_running(&t.tt_timer));
}

// Due on the next run, though the rings are not
static void
test_zero_timer(void **state)
{
	struct test_timer t;

	test_timer_init(&t, &test_wheel);
	gt_timer_set(&test_wheel, &t.tt_timer, 0);
	assert_true(gt_timer_is_running(&t.tt_timer));
	assert_false(gt_timer_wheel_is_empty(&test_wheel));
	assert_int_equal(gt_timer_wheel_timeout(&test_wheel), 0);

	gt_timer_wheel_run(&test_wheel, TEST_NOW + 1, test_timer_call);
	assert_int_equal(t.tt_n_calls, 1);
	assert_false(gt_timer_is_running(&t.tt_timer));
	assert_true(gt_timer_wheel_is_empty(&test_wheel));
	assert_int_equal(gt_timer_wheel_timeout(&test_wheel),
			 GT_TIMER_EXPIRE_MIN);
}

// Set to 0 again from its call, a timer runs once per run, not in a loop
static void
test_zero_timer_rearm(void **state)
{
	struct test_timer t;

	test_timer_init(&t, &test_wheel);
	t.tt_rearm = 1;
	gt_timer_set(&test_wheel, &t.tt_timer, 0);

	gt_timer_wheel_run(&test_wheel, TEST_NOW, test_timer_call);
	assert_int_equal(t.tt_n_calls, 1);
	assert_true(gt_timer_is_running(&t.tt_timer));

	gt_timer_wheel_run(&test_wheel, TEST_NOW, test_timer_call);
	assert_int_equal(t.tt_n_calls, 2);

	gt_timer_cancel(&test_wheel, &t.tt_timer);
	assert_false(gt_timer_is_running(&t.tt_timer));
}

static void
test_zero_timer_cancel(void **state)
{
	struct test_timer t;

	test_timer_init(&t, &test_wheel);
	gt_timer_set(&test_wheel, &t.tt_timer, 0);
	gt_timer_cancel(&test_wheel, &t.tt_timer);
	assert_false(gt_timer_is_running(&t.tt_timer));
	assert_true(gt_timer_wheel_is_empty(&test_wheel));

	gt_timer_wheel_run(&test_wheel, TEST_NOW, test_timer_call);
	assert_int_equal(t.tt_n_calls, 0);
}

static void
test_zero_timer_migrate(void **state)
{
	struct test_timer t;

	test_timer_init(&t, &test_wheel2);
	gt_timer_set(&test_wheel, &t.tt_timer, 0);
	gt_timer_wheel_migrate(&test_wheel2, &test_wheel);
	assert_true(gt_timer_wheel_is_empty(&test_wheel));
	assert_int_equal(gt_timer_wheel_timeout(&test_wheel2), 0);

	gt_timer_wheel_run(&test_wheel, TEST_NOW, test_timer_call);
	assert_int_equal(t.tt_n_calls, 0);
	gt_timer_wheel_run(&test_wheel2, TEST_NOW, test_timer_call);
	assert_int_equal(t.tt_n_calls, 1);
}

int
main(int argc, char **argv)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test_setup_teardown(test_timer, setup, teardown),
		cmocka_unit_test_setup_teardown(test_short_timer, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_zero_timer, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_zero_timer_rearm, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_zero_timer_cancel, setup,
						teardown),
		cmocka_unit_test_setup_teardown(test_zero_timer_migrate, setup,
						teardown),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
