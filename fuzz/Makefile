SHELL := /usr/bin/env bash
ROOT  := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
RUN   := $(ROOT)/fuzz/run.sh

.PHONY: all setup extract specgen seedgen fuzz triage test clean clean-all

all:
	@$(RUN) all

setup:
	@$(RUN) setup

extract:
	@$(RUN) extract

specgen:
	@$(RUN) specgen

seedgen:
	@$(RUN) seedgen

fuzz:
	@$(RUN) fuzz

triage:
	@$(RUN) triage

test:
	@$(RUN) test

# Clean transient build/pass artifacts while preserving panic & deadlock tests.
clean:
	rm -rf $(ROOT)/work/seeds/raw $(ROOT)/work/seeds/valid $(ROOT)/work/seeds/llm_cache $(ROOT)/work/seeds/query_prompts
	python3 -c 'import sys; sys.path.insert(0, "$(ROOT)/fuzz"); from common import paths; from triage import triage; triage.preserve_anomaly_tests(paths.WORK/"batches", paths.WORK/"triage/crashes", paths.WORK/"preserved", prune_normal_batches=True)'

clean-all:
	rm -rf $(ROOT)/work
