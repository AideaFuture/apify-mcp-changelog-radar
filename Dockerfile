FROM apify/actor-node:22

COPY package*.json ./

RUN npm --quiet set progress=false \
    && npm install --omit=dev --omit=optional \
    && echo "Installed NPM packages:" \
    && (npm list --omit=dev --all || true) \
    && node --version \
    && npm --version \
    && rm -rf ~/.npm

COPY . ./

CMD ["npm", "start", "--silent"]
