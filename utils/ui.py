"""UI Utilities - Handles console output with colors and formatting"""

import click
from contextlib import contextmanager
import sys


def welcome():
    """Display welcome banner."""
    click.echo()
    click.echo(click.style("=================================================", fg="green", bold=True))
    click.echo(click.style("  imcrypt  v2.0.0 (Python Edition)            ", fg="white", bold=True, bg="green"))
    click.echo(click.style("  Secure Image Encryption CLI                  ", fg="green"))
    click.echo(click.style("  by theninza <https://theninza.me>            ", fg="green"))
    click.echo(click.style("=================================================", fg="green", bold=True))
    click.echo()


def success(title, message):
    """Display success message."""
    click.echo()
    click.echo(click.style("OK ", fg="green", bold=True) + click.style(title, fg="green", bold=True))
    click.echo(click.style(message, fg="white"))
    click.echo()


def error(title, message):
    """Display error message."""
    click.echo()
    click.echo(click.style("ERROR ", fg="red", bold=True) + click.style(title, fg="red", bold=True))
    click.echo(click.style(message, fg="red"))
    click.echo()


def warning(message):
    """Display warning message."""
    click.echo(click.style("WARNING: ", fg="yellow", bold=True) + click.style(message, fg="yellow"))


def info(message):
    """Display info message."""
    click.echo(click.style("INFO: ", fg="blue") + click.style(message, fg="blue"))


@contextmanager
def spinner(message):
    """Context manager for showing a spinner with a message."""
    class Spinner:
        def __init__(self, msg):
            self.msg = msg
            self._done = False
            prefix = click.style("WORKING: ", fg="cyan")
            suffix = click.style(msg, fg="cyan")
            click.echo(prefix + suffix, nl=False)
            sys.stdout.flush()

        def ok(self, success_msg):
            if not self._done:
                prefix = click.style("DONE ", fg="green", bold=True)
                suffix = click.style(success_msg, fg="green")
                click.echo(prefix + suffix)
                self._done = True

        def fail(self, error_msg):
            if not self._done:
                prefix = click.style("FAIL ", fg="red", bold=True)
                suffix = click.style(error_msg, fg="red")
                click.echo(prefix + suffix)
                self._done = True

    s = Spinner(message)
    try:
        yield s
        if not s._done:
            s.ok(message.replace("...", " completed"))
    except Exception as e:
        if not s._done:
            s.fail(str(e))
        raise
