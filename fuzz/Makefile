SHELL := /usr/bin/env bash
ROOT  := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
RUN   := $(ROOT)/fuzz/run.sh

.PHONY: all setup extract specgen seedgen fuzz triage test clean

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

clean:
	rm -rf $(ROOT)/work
