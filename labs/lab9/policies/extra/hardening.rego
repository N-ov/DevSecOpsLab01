package main

import rego.v1

# Pod spec for a Deployment (extend here for Pod/StatefulSet/DaemonSet if needed).
pod := input.spec.template.spec if input.kind == "Deployment"

# 1. Every container must run as non-root (satisfied at pod-level OR container-level).
deny contains msg if {
	pod
	some c in pod.containers
	not pod.securityContext.runAsNonRoot == true
	not c.securityContext.runAsNonRoot == true
	msg := sprintf("container %q must run as non-root (runAsNonRoot: true at pod or container level)", [c.name])
}

# 2. Every container must forbid privilege escalation.
deny contains msg if {
	pod
	some c in pod.containers
	not c.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("container %q must set allowPrivilegeEscalation: false", [c.name])
}

# 3. Every container must drop ALL Linux capabilities.
deny contains msg if {
	pod
	some c in pod.containers
	not "ALL" in {cap | some cap in c.securityContext.capabilities.drop}
	msg := sprintf("container %q must drop ALL capabilities", [c.name])
}

# 4. Every container must declare a memory limit (prevents node-level memory exhaustion / noisy-neighbour).
deny contains msg if {
	pod
	some c in pod.containers
	not c.resources.limits.memory
	msg := sprintf("container %q must set resources.limits.memory", [c.name])
}

# 5. Every image must be pinned by digest, not a mutable tag.
deny contains msg if {
	pod
	some c in pod.containers
	not contains(c.image, "@sha256:")
	msg := sprintf("container %q image must be pinned by @sha256: digest, not a tag (%s)", [c.name, c.image])
}
