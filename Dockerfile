FROM python:3.12-slim

LABEL title="RUGSHIELD Pro" \
      description="Smart Contract Rug-Pull Detector by DARK IBRAHIM" \
      version="3.0.6"

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY rugshield/ rugshield/
COPY data/ data/
COPY templates/ templates/
COPY README.md LICENSE CHANGELOG.md pyproject.toml ./

# Read-only tool: no ports, no secrets baked in.
# Pass ETHERSCAN_API_KEY at runtime if you have one:
#   docker run --rm -e ETHERSCAN_API_KEY=... rugshield \
#       scan 0xTokenAddress --chain eth
ENTRYPOINT ["python", "-m", "rugshield"]
CMD ["--help"]
