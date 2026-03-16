.PHONY: lint test format clean

lint:
	python -m py_compile $(shell find src tests -name "*.py")
	@echo "Lint passed (syntax check only — add ruff/flake8 for full linting)"

test:
	python -m pytest tests/

format:
	@echo "Add ruff or black to dev dependencies to enable formatting"

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "dist" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "build" -exec rm -rf {} + 2>/dev/null || true
	@echo "Clean done"
