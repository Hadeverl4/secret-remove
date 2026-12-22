FROM node:24-slim
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates ripgrep python3 && rm -rf /var/lib/apt/lists/* \
 && npm install -g @anthropic-ai/claude-code @openai/codex && npm cache clean --force
COPY mcp.js proxy.js allowed-hosts.txt /app/
COPY --chown=node:node GUIDE.md /home/node/.claude/CLAUDE.md
COPY --chown=node:node GUIDE.md /home/node/.codex/AGENTS.md
RUN mkdir -p /workspace && chown -R node:node /home/node /workspace
ENV DISABLE_AUTOUPDATER=1
USER node
WORKDIR /workspace
