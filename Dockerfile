# CleanByte cloud scanner. Runs as a Cloud Run job in the client's own Google Cloud project.
# node:22-slim, pinned by digest (multi-platform index, read from Docker Hub on 2026-12-05). Update it on purpose.
FROM node:22-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY shared ./shared
COPY src ./src
USER node
ENTRYPOINT ["node", "src/main.js"]
CMD ["check"]
