PYTHON ?= .venv/bin/python

.PHONY: demo verify

demo:
	$(PYTHON) examples/buggy_pr_demo/run_demo.py

verify:
	./scripts/verify_all.sh
