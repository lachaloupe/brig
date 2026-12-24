# Claude Code, and the tools it uses, for the profiles claude and claude-key.
# Add those you want it to have to brig's copy, in ~/.config/brig/images/claude: the next brig run claude builds it again.
FROM node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git ripgrep && rm -rf /var/lib/apt/lists/*
# renovate: datasource=npm depName=@anthropic-ai/claude-code
ARG CLAUDE_CODE_VERSION=2.1.358
RUN npm install -g @anthropic-ai/claude-code@$CLAUDE_CODE_VERSION && claude --version
