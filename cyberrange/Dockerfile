FROM node:22-alpine

WORKDIR /app
COPY bridge.js /app/bridge.js
COPY public /app/public

RUN mkdir -p /var/log/cyberrange

EXPOSE 8112
CMD ["node", "/app/bridge.js"]
