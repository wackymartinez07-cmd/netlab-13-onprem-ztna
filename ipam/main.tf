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
    wan = merge(
      { for i, name in ["chicago_inside", "dallas_inside", "public_inside", "sensor_inside"] :
        name => cidrsubnet(cidrsubnet(var.intent.site_cidr, 8, 250), 6, i)
      },
      { for name, i in { public = 0, chicago_hq = 1, dallas_hq = 2, chicago = 4, dallas = 5 } :
        name => cidrsubnet(var.intent.isp_cidr, 6, i)
      },
      { for i in range(8) :
        "isp${floor(i / 4) + 1}_${i % 4 + 1}" => cidrsubnet(var.intent.isp_cidr, 6, 8 + i)
      }
    )
    published = var.intent.published_cidr
  }
}

output "prefixes" {
  value = local.prefixes
}
