"""Package entrypoint allowing `python -m agent` without RuntimeWarning."""

from agent.agent import _cli

if __name__ == "__main__":
    _cli()
