FROM node:20-alpine

WORKDIR /app
COPY blockchain/package.json blockchain/package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY blockchain/ ./
RUN npx hardhat compile

EXPOSE 8545

# Start the node, then deploy MedChainLedger once it is reachable (the first deploy from the
# default account lands at the address recorded in backend/app/blockchain/contract_metadata.json).
CMD ["sh", "-c", "npx hardhat node --hostname 0.0.0.0 --port 8545 & NODE_PID=$!; until npx hardhat run scripts/deploy.js --network localhost; do sleep 2; done; wait $NODE_PID"]
