#!/usr/bin/env python3
"""
Deploy & Seed Amazon Neptune Serverless Cluster for Decision Archaeology
========================================================================
Provisions an Amazon Neptune Serverless cluster (Engine 1.4.8.0, 1.0–8.0 NCUs)
with least-privilege security group ingress (`SourceSecurityGroupId`) via AWS
CloudFormation, or connects to an existing `NEPTUNE_ENDPOINT` and executes
parameterized `openCypher` `MERGE` transactions via `boto3.client('neptunedata')`.

Usage:
  # 1. Seed an existing Neptune Serverless cluster:
  export AWS_REGION="us-west-2"
  export NEPTUNE_ENDPOINT="your-cluster.cluster-xxxx.us-west-2.neptune.amazonaws.com"
  python deploy_and_seed_neptune.py --seed-only

  # 2. Export the least-privilege CloudFormation template:
  python deploy_and_seed_neptune.py --export-cfn neptune-serverless-stack.yaml

  # 3. Export the raw openCypher seed script (.cypher) for Neptune Workbench:
  python deploy_and_seed_neptune.py --export-cypher seed_neptune.cypher
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

from mcp_server import NeptuneArchaeologyStore

CFN_FILE_PATH = Path(__file__).parent / "neptune-serverless-stack.yaml"

def get_cloudformation_template() -> str:
    """Loads CloudFormation template directly from neptune-serverless-stack.yaml to prevent drift."""
    if CFN_FILE_PATH.exists():
        return CFN_FILE_PATH.read_text(encoding="utf-8")
    return CLOUDFORMATION_TEMPLATE

CLOUDFORMATION_TEMPLATE = """AWSTemplateFormatVersion: '2010-09-09'
Description: Decision Archaeology Agent — Amazon Neptune Serverless Knowledge Graph Cluster with Least-Privilege IAM Roles
Parameters:
  VpcId:
    Type: AWS::EC2::VPC::Id
    Description: VPC ID where Amazon Neptune Serverless and AgentCore VPC connector reside
  SubnetIds:
    Type: List<AWS::EC2::Subnet::Id>
    Description: Private subnet IDs (at least two AZs) for the Neptune DBSubnetGroup
  ClientSecurityGroupId:
    Type: AWS::EC2::SecurityGroup::Id
    Description: Security Group ID of the Bedrock AgentCore Runtime / MCP Server container allowed to query port 8182
Resources:
  NeptuneSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Allow HTTPS 8182 openCypher/Gremlin access strictly from ClientSecurityGroupId
      VpcId: !Ref VpcId
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 8182
          ToPort: 8182
          SourceSecurityGroupId: !Ref ClientSecurityGroupId
  NeptuneSubnetGroup:
    Type: AWS::Neptune::DBSubnetGroup
    Properties:
      DBSubnetGroupDescription: Decision Archaeology Neptune Private Subnets
      SubnetIds: !Ref SubnetIds
  DecisionArchaeologyNeptuneCluster:
    Type: AWS::Neptune::DBCluster
    Properties:
      EngineVersion: '1.4.8.0'
      DBSubnetGroupName: !Ref NeptuneSubnetGroup
      VpcSecurityGroupIds:
        - !Ref NeptuneSecurityGroup
      IamAuthEnabled: true
      StorageEncrypted: true
      ServerlessScalingConfiguration:
        MinCapacity: 1.0
        MaxCapacity: 8.0
  DecisionArchaeologyNeptuneInstance:
    Type: AWS::Neptune::DBInstance
    Properties:
      DBClusterIdentifier: !Ref DecisionArchaeologyNeptuneCluster
      DBInstanceClass: db.serverless
  NeptuneReadOnlyExecutionRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: DecisionArchaeologyNeptuneReadOnlyRole
      Description: Read-only query execution role for forensic audits and query_knowledge_graph
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service:
                - bedrock.amazonaws.com
                - ecs-tasks.amazonaws.com
            Action: sts:AssumeRole
      Policies:
        - PolicyName: NeptuneReadOnlyQueryPolicy
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - neptune-db:connect
                  - neptune-db:ReadDataViaQuery
                Resource:
                  - !Sub "arn:aws:neptune-db:${AWS::Region}:${AWS::AccountId}:${DecisionArchaeologyNeptuneCluster}/*"
  NeptuneWriteExecutionRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: DecisionArchaeologyNeptuneWriteRole
      Description: Authorized write execution role for record_decision_artifact
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Service:
                - bedrock.amazonaws.com
                - ecs-tasks.amazonaws.com
            Action: sts:AssumeRole
      Policies:
        - PolicyName: NeptuneWriteQueryPolicy
          PolicyDocument:
            Version: '2012-10-17'
            Statement:
              - Effect: Allow
                Action:
                  - neptune-db:connect
                  - neptune-db:ReadDataViaQuery
                  - neptune-db:WriteDataViaQuery
                Resource:
                  - !Sub "arn:aws:neptune-db:${AWS::Region}:${AWS::AccountId}:${DecisionArchaeologyNeptuneCluster}/*"
Outputs:
  NeptuneEndpoint:
    Description: Amazon Neptune Serverless Cluster Writer Endpoint
    Value: !GetAtt DecisionArchaeologyNeptuneCluster.Endpoint
  NeptunePort:
    Value: !GetAtt DecisionArchaeologyNeptuneCluster.Port
  NeptuneReadOnlyRoleArn:
    Description: IAM Role ARN for read-only forensic queries (connect + ReadDataViaQuery)
    Value: !GetAtt NeptuneReadOnlyExecutionRole.Arn
  NeptuneWriteRoleArn:
    Description: IAM Role ARN for decision recording (connect + ReadDataViaQuery + WriteDataViaQuery)
    Value: !GetAtt NeptuneWriteExecutionRole.Arn
"""


def generate_opencypher_seed_statements() -> List[Dict[str, Any]]:
    store = NeptuneArchaeologyStore()
    statements: List[Dict[str, Any]] = []

    for vid, v in store.vertices.items():
        label = v.get("label", "Vertex")
        props = {k: val for k, val in v.items() if k != "label"}
        set_clauses = ", ".join(f"n.{k} = ${k}" for k in props.keys())
        cypher = f"MERGE (n:{label} {{id: $id}}) SET {set_clauses} RETURN n.id"
        statements.append({"query": cypher, "parameters": props})

    for edge in store.edges:
        rel = edge["rel"]
        cypher = (
            f"MATCH (a {{id: $from_id}}), (b {{id: $to_id}}) "
            f"MERGE (a)-[r:{rel}]->(b) RETURN type(r)"
        )
        statements.append(
            {
                "query": cypher,
                "parameters": {"from_id": edge["from"], "to_id": edge["to"]},
            }
        )
    return statements


def seed_live_neptune(endpoint: str, port: int, region: str) -> None:
    import boto3

    endpoint_url = f"https://{endpoint}:{port}"
    client = boto3.client("neptunedata", region_name=region, endpoint_url=endpoint_url)
    stmts = generate_opencypher_seed_statements()
    print(f"Seeding {len(stmts)} openCypher statements into {endpoint_url}...")
    for idx, item in enumerate(stmts, 1):
        client.execute_open_cypher_query(
            openCypherQuery=item["query"],
            parameters=json.dumps(item["parameters"]),
        )
        if idx % 10 == 0 or idx == len(stmts):
            print(f"  [{idx}/{len(stmts)}] statements committed")
    print("Amazon Neptune Serverless seeding complete!")


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision and seed Amazon Neptune Serverless")
    parser.add_argument("--seed-only", action="store_true", help="Seed NEPTUNE_ENDPOINT via boto3 neptunedata")
    parser.add_argument("--export-cypher", type=str, help="Write standalone .cypher seed file")
    parser.add_argument("--export-cfn", type=str, help="Write CloudFormation template YAML")
    args = parser.parse_args()

    if args.export_cfn:
        with open(args.export_cfn, "w", encoding="utf-8") as f:
            f.write(get_cloudformation_template())
        print(f"Wrote CloudFormation template to {args.export_cfn}")
        return

    if args.export_cypher:
        stmts = generate_opencypher_seed_statements()
        lines = ["// Decision Archaeology Agent — Amazon Neptune openCypher Seed Script"]
        for item in stmts:
            q = item["query"]
            for k, v in item["parameters"].items():
                rep = json.dumps(v)
                q = re.sub(rf"\${k}\b", rep, q)
            lines.append(q + ";")
        with open(args.export_cypher, "w") as f:
            f.write("\n".join(lines) + "\n")
        print(f"Exported {len(stmts)} openCypher MERGE statements to {args.export_cypher}")
        return

    if args.seed_only:
        ep = os.getenv("NEPTUNE_ENDPOINT", "")
        if not ep:
            print("ERROR: Set NEPTUNE_ENDPOINT environment variable first.", file=sys.stderr)
            sys.exit(1)
        seed_live_neptune(ep, int(os.getenv("NEPTUNE_PORT", "8182")), os.getenv("AWS_REGION", "us-west-2"))
        return

    parser.print_help()


if __name__ == "__main__":
    main()