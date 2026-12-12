# The EU stack's network, the US stack's shape: two public subnets with one
# NAT gateway, two private subnets, flow logs to the log archive. A VPC
# peering connection to the US stack's VPC is the private path the two
# databases' logical replication needs; only the databases' security groups
# admit the other side, and only on 5432 (the US stack adds its half of the
# routes and rules once the connection is active).

data "aws_availability_zones" "this" {
  state = "available"
}

resource "aws_vpc" "this" {
  cidr_block           = local.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "app-eu"
  }
}

resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(local.cidr, 8, count.index)
  availability_zone = data.aws_availability_zones.this.names[count.index]

  tags = {
    Name = "app-eu-public-${count.index}"
  }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(local.cidr, 8, count.index + 10)
  availability_zone = data.aws_availability_zones.this.names[count.index]

  tags = {
    Name = "app-eu-private-${count.index}"
  }
}

# The database's own subnets: the US stack's database admits only these, and
# only they route to it (aws_route_table.db).
resource "aws_subnet" "db" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = local.db_cidrs[count.index]
  availability_zone = data.aws_availability_zones.this.names[count.index]

  tags = {
    Name = "app-eu-db-${count.index}"
  }
}

resource "aws_route_table_association" "db" {
  count          = 2
  subnet_id      = aws_subnet.db[count.index].id
  route_table_id = aws_route_table.db.id
}

resource "aws_eip" "nat" {
  domain = "vpc"
}

resource "aws_nat_gateway" "this" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public[0].id
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.this.id
  }
}

# The database's subnets route to the US stack's VPC over the peering and
# nowhere else: no default route, and no task here has a route to the US.
resource "aws_route_table" "db" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block                = local.us_cidr
    vpc_peering_connection_id = aws_vpc_peering_connection.us.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_flow_log" "this" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "arn:aws:s3:::pqr-log-archive-${local.ids.security}/flow-logs/"
  max_aggregation_interval = 600
}

resource "aws_security_group" "tasks" {
  name        = "scheduled-tasks"
  description = "Scheduled tasks: HTTPS out only"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "tasks_https" {
  security_group_id = aws_security_group.tasks.id
  description       = "HTTPS to AWS APIs and the certificate authority"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# ---------------------------------------------------------------- peering with the US stack

# Same account, two regions: this stack requests, and accepts on the US side.
# The name is what the US stack looks the connection up by.
resource "aws_vpc_peering_connection" "us" {
  vpc_id      = aws_vpc.this.id
  peer_vpc_id = data.aws_vpc.us.id
  peer_region = local.us_region

  tags = {
    Name = "pqr-us-eu"
  }
}

resource "aws_vpc_peering_connection_accepter" "us" {
  region                    = local.us_region
  vpc_peering_connection_id = aws_vpc_peering_connection.us.id
  auto_accept               = true

  tags = {
    Name = "pqr-us-eu"
  }
}

# ---------------------------------------------------------------- VPC endpoints

# The agent and the signing service reach AWS only through these: images,
# logs, KMS, secrets, the model (Bedrock's runtime) and S3.
resource "aws_security_group" "endpoints" {
  name        = "vpc-endpoints"
  description = "Interface endpoints: HTTPS from the agent and the signing service"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "endpoints" {
  for_each                     = { agent = aws_security_group.agent.id, packsigner = aws_security_group.packsigner.id }
  security_group_id            = aws_security_group.endpoints.id
  description                  = "HTTPS from the ${each.key}"
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(["kms", "ecr.api", "ecr.dkr", "logs", "secretsmanager", "bedrock-runtime"])
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${local.region}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${local.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}
