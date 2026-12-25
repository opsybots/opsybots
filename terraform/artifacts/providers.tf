# SPDX-License-Identifier: Apache-2.0
terraform {
  # 1.11 for tests/artifacts.tftest.hcl (mock_provider). The provider stays on 5.x: these buckets
  # hold published artifacts, and a provider major is a separate decision.
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.70" }
  }
  # Partial configuration: bucket and dynamodb_table come from terraform/backend.<account>.hcl.
  backend "s3" {
    key     = "artifacts/opsybots.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}

provider "aws" {
  alias  = "use1"
  region = "us-east-1"
}

provider "aws" {
  alias  = "usw2"
  region = "us-west-2"
}

provider "aws" {
  alias  = "euw1"
  region = "eu-west-1"
}

provider "aws" {
  alias  = "euc1"
  region = "eu-central-1"
}

provider "aws" {
  alias  = "apse2"
  region = "ap-southeast-2"
}

provider "aws" {
  alias  = "apne1"
  region = "ap-northeast-1"
}
