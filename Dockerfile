# IntentShield with its dev group (tests), no ML extras, so reviewers need not build anything themselves.
#   docker build -t intentshield .
#   docker run --rm intentshield                                    # verify the demo proxy end to end
#   docker run --rm intentshield pytest -q                          # the code tests; the study's tests need docs/ and results/
#                                                                   # from a clone, which the image leaves out, and skip
#   echo '<hook event JSON>' | docker run --rm -i intentshield intentshield-hook claude
FROM python:3.15-slim@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f
COPY --from=ghcr.io/astral-sh/uv:0.11.16@sha256:440fd6477af86a2f1b38080c539f1672cd22acb1b1a47e321dba5158ab08864d /uv /usr/local/bin/uv
WORKDIR /app
# The dependencies first: a change of the code does not install them again.
COPY pyproject.toml uv.lock ./
RUN uv sync --group dev --frozen --no-install-project
COPY . .
RUN uv sync --group dev --frozen && useradd --create-home intentshield && chown -R intentshield /app
USER intentshield
ENV PATH="/app/.venv/bin:$PATH" INTENTSHIELD_INTENT_MODEL_DIR=/nonexistent
CMD ["intentshield-mcp-verify", "--config", "configs/mcp-proxy.demo.json", "--stdio"]
