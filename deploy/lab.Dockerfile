# Sentinel hosted lab: his gateway + the protected app + the 100-vector attack page, in one image.
#
# Both repositories are public, so the image is built from source with no credentials baked in.
# The lab token, the Supabase ingest URL and its key arrive as environment variables at run time.
FROM node:22-bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
ARG SENTINEL_REF=main
ARG ATTACK_REF=main

RUN git clone --depth 1 --branch "${SENTINEL_REF}" https://github.com/abrahymbarmak129-del/sentinel.git /app/sentinel \
 && git clone --depth 1 --branch "${ATTACK_REF}" https://github.com/abrahymbarmak129-del/sentinel-attack-platform.git /app/attack

ENV PORT=7860 \
    APP_PORT=8700 \
    LAB_RUNNER_PORT=8790 \
    LAB_PLATFORM_DIR=/app/attack \
    MIRROR_ONLY_LOOPBACK=1

EXPOSE 7860
CMD ["node", "/app/sentinel/gateway/defense/hosted.mjs"]
