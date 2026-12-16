terraform {
  required_version = ">= 1.13.5, < 2.0.0"
}

variable "intent" {
  type = object({
    site_cidr      = string
    lan_ids        = list(number)
    handoffs       = list(number)
    workers_cidr   = string
    external_vlans = list(number)
    isp_cidr       = string
    published_cidr = string
  })
}

locals {
  prefixes = {
    lan = merge(
      { for v in var.intent.lan_ids : tostring(v) => cidrsubnet(var.intent.site_cidr, 8, v) },
      { for v in var.intent.handoffs : tostring(v) => cidrsubnet(var.intent.site_cidr, 13, v * 32) },
      { for i, v in var.intent.external_vlans : tostring(v) => cidrsubnet(var.intent.workers_cidr, 2, i) }
    )
    wan       = [var.intent.isp_cidr]
    published = var.intent.published_cidr
  }
}

output "prefixes" {
  value = local.prefixes
}
