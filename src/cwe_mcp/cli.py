from importlib.metadata import version
from typing import Annotated

import typer

app = typer.Typer(add_completion=False)


@app.command()
def main(
    ctx: typer.Context,
    show_version: Annotated[
        bool, typer.Option("--version", help="Show the installed version and exit.")
    ] = False,
) -> None:
    """Show information about cwe-mcp."""
    if show_version:
        typer.echo(f"cwe-mcp {version('cwe-mcp')}")
    else:
        typer.echo(ctx.get_help())
