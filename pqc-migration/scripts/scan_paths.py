"""Directory exclusions shared by the scanner and inventory exports."""

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "dist", "build", "vendor",
    "__pycache__", ".idea", ".gradle", "target", ".next", ".tox", "site-packages",
    "Pods", ".dart_tool", ".terraform", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "coverage", "htmlcov", ".nuxt", ".svelte-kit", ".turbo",
}
