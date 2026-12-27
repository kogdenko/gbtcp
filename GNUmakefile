# SPDX-License-Identifier: LGPL-2.1-only

ifeq ($(TEST),)
TEST=*
endif

ifeq ($(FAILFAST),)
FAILFAST=0
endif

TEST_ARGS=-p=$(TEST) -f=$(FAILFAST)

# The python tests run as root: sudo resets PATH, and `python3` would be the
# system's, without the venv's packages. The repo's .venv, if any
PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

ifneq ($(TESTER_INTERFACE),)
TEST_ARGS += --tester-interface $(TESTER_INTERFACE)
endif

ifneq ($(TESTED_INTERFACE),)
TEST_ARGS += --tested-interface $(TESTED_INTERFACE)
endif

ifneq ($(TAGS),)
TEST_ARGS += --tags $(TAGS)
endif

ifneq ($(CPUS),)
TEST_ARGS += --cpus $(CPUS)
else
ifneq ($(CPU_COUNT),)
TEST_ARGS += -c $(CPU_COUNT)
else
TEST_ARGS += -c 2
endif
endif

ifneq ($(CONNECT),)
TEST_ARGS += --connect $(CONNECT)
endif

ifneq ($(TREX),)
TEST_ARGS += --trex $(TREX)
endif

ifneq ($(MAIN_CPU),)
TEST_ARGS += --main-cpu $(MAIN_CPU)
endif

ifneq ($(VERBOSE),)
TEST_ARGS += --verbose $(VERBOSE)
endif

.PHONY: test-help
test-help:
	@echo 'Targets:'
	@echo '  test-debug            build build-debug, run the unit and the python tests'
	@echo '  test-release          the same for build-release'
	@echo '  test-debugoptimized   the same for build-debugoptimized'
	@echo '  test-list             list the python tests'
	@echo '  test-help             this help'
	@echo ''
	@echo 'Variables (make test-release VAR=value ...):'
	@echo '  TEST=glob             run only the tests matching glob (default: *)'
	@echo '  FAILFAST=0|1          stop after the first failure (default: 0)'
	@echo '  PYTHON=path           python of the tests (default: .venv/bin/python, if any)'
	@echo '  TAGS=tag[,tag]        test tags: e2e, fast, infra, xdp, bsd44, cpu-scaling, trex'
	@echo '  TESTED_INTERFACE=if[,if]  tested interfaces (l2fwd needs two)'
	@echo '  TESTER_INTERFACE=if[,if]  tester interfaces, peers of the tested ones'
	@echo '  CPUS=cpulist          cpus to run on (overrides CPU_COUNT)'
	@echo '  CPU_COUNT=N           number of cpus to run on (default: 2)'
	@echo '  MAIN_CPU=N            pin the gbtcpd main thread to cpu N (default: 0)'
	@echo '  CONNECT=ip:port       connect to an e2e server'
	@echo '  TREX=dir              TRex directory: tag trex with a local tester (default: trex/)'
	@echo '  VERBOSE=N             verbosity level'
	@echo ''
	@echo 'Examples:'
	@echo '  make test-release TAGS=e2e,fast FAILFAST=1'
	@echo "  make test-debug TEST='*socket*'"

.PHONY: test-list
test-list:
	@$(PYTHON) ./test/run.py --list

.PHONY: fix-codestyle
fix-codestyle:
	find . -name '*.c' -o -name '*.h' | xargs clang-format --style=file -i

.PHONY: build-debug
build-debug:
	ninja -C build-debug
.PHONY: test-debug
test-debug: build-debug
	./scripts/run-unit-tests.sh build-debug '$(TEST)' $(FAILFAST)
	$(PYTHON) ./test/run.py $(TEST_ARGS) --builddir=./build-debug

.PHONY: build-release
build-release:
	ninja -C build-release
.PHONY: test-release
test-release: build-release
	./scripts/run-unit-tests.sh build-release '$(TEST)' $(FAILFAST)
	$(PYTHON) ./test/run.py $(TEST_ARGS) --builddir=./build-release

.PHONY: build-debugoptimized
build-debugoptimized:
	ninja -C build-debugoptimized
.PHONY: test-debugoptimized
test-debugoptimized: build-debugoptimized
	./scripts/run-unit-tests.sh build-debugoptimized '$(TEST)' $(FAILFAST)
	$(PYTHON) ./test/run.py $(TEST_ARGS) --builddir=./build-debugoptimized

.PHONY: clean
clean:
	rm -rf build-debug build-release build-debugoptimized
	find ./py -name '*_pb2.py' | xargs rm -f
	find . -name '__pycache__' | xargs rm -rf
	find . -name config.py | xargs rm -f
