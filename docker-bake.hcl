group "default" {
  targets = ["canary"]
}

target "canary" {
  context   = "images/canary"
  platforms = ["linux/amd64"]
  tags      = ["ghcr.io/mahn-ke/canarytokens-by-vincent/canary:latest"]
  labels = {
    "org.opencontainers.image.source" = "https://github.com/mahn-ke/canarytokens-by-vincent"
  }
}
