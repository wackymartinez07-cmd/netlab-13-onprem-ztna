terraform {
  required_version = ">= 1.13.5, < 2.0.0"
}

variable "intent" {
  type = object({
    site_cidr = string
    lan_ids   = list(number)
    wan_count = number
  })
}

locals {
  prefixes = {
    lan = {
      for v in var.intent.lan_ids : tostring(v) => cidrsubnet(var.intent.site_cidr, 8, v)
    }
    wan = [
      for k in range(var.intent.wan_count) : cidrsubnet(cidrsubnet(var.intent.site_cidr, 8, 250), 6, k)
    ]
  }
}

output "prefixes" {
  value = local.prefixes
}
