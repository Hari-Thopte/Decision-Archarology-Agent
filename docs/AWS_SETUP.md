# Live AWS Setup Guide (Amazon Neptune Serverless & Bedrock)

This guide is **optional** — the Decision Archaeology Agent runs out-of-the-box in offline mode (`--dev` or `--selftest`) with zero AWS setup. Use this guide when deploying to live **Amazon Neptune Serverless** and **Amazon Bedrock**.

---

## 1. Prerequisites
- AWS CLI configured with permissions for CloudFormation, VPC, Neptune (`neptune-db:*`), and Bedrock (`bedrock:InvokeModel`).
- Model access enabled in Amazon Bedrock for `us.anthropic.claude-3-7-sonnet-20250219-v1:0` (or `claude-3-5-sonnet` / `amazon.nova-pro-v1:0`).

## 2. Deploy Least-Privilege Neptune Serverless Cluster

```bash
aws cloudformation deploy \
  --template-file neptune-serverless-stack.yaml \
  --stack-name decision-archaeology-neptune \
  --parameter-overrides \
      VpcId=vpc-xxxxxxxx \
      SubnetIds=subnet-aaaa,subnet-bbbb \
      ClientSecurityGroupId=sg-yyyyyyyy
```

## 3. Seed the Provenance Knowledge Graph

```bash
export AWS_REGION="us-west-2"
export NEPTUNE_ENDPOINT="your-cluster.cluster-xxxx.us-west-2.neptune.amazonaws.com"
python deploy_and_seed_neptune.py --seed-only
```

## 4. Run in Strict Live AWS Mode

```bash
export MCP_AUTH_TOKEN="your-production-secret"
export STRICT_AWS_MODE="true"
export STRICT_NEPTUNE_MODE="true"
export BEDROCK_MODEL_ID="us.anthropic.claude-3-7-sonnet-20250219-v1:0"
python mcp_server.py
```

See [FAILURE_MODES_AND_RECOVERY.md](FAILURE_MODES_AND_RECOVERY.md) if you encounter VPC `:8182` timeouts or Bedrock throttling.
