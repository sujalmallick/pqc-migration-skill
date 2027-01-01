"""Directory exclusions and lockfile names shared by the scanner and inventory exports."""

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "dist", "build", "vendor",
    "__pycache__", ".idea", ".gradle", "target", ".next", ".tox", "site-packages",
    "Pods", ".dart_tool", ".terraform", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "coverage", "htmlcov", ".nuxt", ".svelte-kit", ".turbo",
}

LOCKFILE_NAMES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.lock", "go.sum", "uv.lock", "poetry.lock",
    "Pipfile.lock", "composer.lock", "Gemfile.lock",
    "packages.lock.json", "gradle.lockfile", "Package.resolved",
}

MANIFEST_DEP_NAMES = {"pom.xml"}
