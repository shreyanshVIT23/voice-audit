"""``python -m voice_audit``.

The ``__name__`` guard is required, not stylistic: with the ``spawn`` start
method (Windows, macOS) every worker process re-imports the main module as
``__mp_main__``. Without the guard, each worker would re-run the CLI.
"""

from voice_audit.cli import app

if __name__ == "__main__":
    app(prog_name="voice-audit")
