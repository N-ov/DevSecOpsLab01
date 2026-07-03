package main

import rego.v1

# Locate the pod spec for both bare Pods and Deployments.
podspec := input.spec.template.spec if input.kind == "Deployment"

podspec := input.spec if input.kind == "Pod"

# 1. Pod must run as non-root.
deny contains msg if {
	podspec
	not podspec.securityContext.runAsNonRoot == true
	msg := "pod securityContext.runAsNonRoot must be true"
}

# 2. Every container must have a read-only root filesystem.
deny contains msg if {
	some c in podspec.containers
	not c.securityContext.readOnlyRootFilesystem == true
	msg := sprintf("container %q must set securityContext.readOnlyRootFilesystem: true", [c.name])
}

# 3. Every container must forbid privilege escalation.
deny contains msg if {
	some c in podspec.containers
	not c.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("container %q must set securityContext.allowPrivilegeEscalation: false", [c.name])
}

# 4. Every container must drop ALL Linux capabilities.
deny contains msg if {
	some c in podspec.containers
	not "ALL" in {cap | some cap in c.securityContext.capabilities.drop}
	msg := sprintf("container %q must drop ALL capabilities", [c.name])
}
