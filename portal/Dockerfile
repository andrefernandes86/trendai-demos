FROM node:20-alpine
WORKDIR /app

# Install deps first for better layer caching
COPY package.json package-lock.json* ./
RUN npm install --omit=dev

# All portal modules (server + auth/tenancy/db/secrets/connections/platform).
COPY *.js ./
COPY public ./public
COPY mockups ./mockups
COPY labs ./labs

ENV PORTAL_PORT=3000
ENV PORTAL_DATA_DIR=/data
RUN mkdir -p /data
EXPOSE 3000

CMD ["node", "server.js"]
