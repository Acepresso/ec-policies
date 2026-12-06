# METADATA
# description: Require METADATA on policy deny and warn rules
# custom:
#   category: custom
package custom.regal.rules.custom["policy-rule-metadata"]

import rego.v1

import data.regal.ast
import data.regal.result

report contains violation if {
	_policy_rule_file(input.regal.file.name)
	some rule in input.rules
	ast.ref_static_to_string(rule.head.ref) in {"deny", "warn"}
	not _has_rule_annotation(rule)

	violation := result.fail(rego.metadata.chain(), result.location(rule))
}

_policy_rule_file(file) if {
	startswith(file, "policy/")
	not contains(file, "/lib/")
	not endswith(file, "_test.rego")
}

_has_rule_annotation(rule) if {
	some annotation in object.get(rule, "annotations", [])
	annotation.scope == "rule"
}
