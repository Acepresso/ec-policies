package custom.regal.rules.custom["policy-rule-metadata_test"]

import rego.v1

import data.custom.regal.rules.custom["policy-rule-metadata"] as rule

test_unannotated_deny_detected if {
	report := rule.report with input as regal.parse_module("policy/release/test.rego", `
		package test

		import rego.v1

		deny contains input.test if {
			input.test
		}
	`)
	count(report) == 1
}

test_unannotated_warn_detected if {
	report := rule.report with input as regal.parse_module("policy/release/test.rego", `
		package test

		import rego.v1

		warn contains "warning" if {
			input.test
		}
	`)
	count(report) == 1
}

test_annotated_rule_not_detected if {
	report := rule.report with input as regal.parse_module("policy/release/test.rego", `
package test

import rego.v1

# METADATA
# scope: rule
# title: Test rule
deny contains "failure" if {
	input.test
}
	`)
	count(report) == 0
}

test_helper_rule_not_detected if {
	report := rule.report with input as regal.parse_module("policy/release/test.rego", `
		package test

		import rego.v1

		allowed if {
			input.test
		}
	`)
	count(report) == 0
}

test_library_test_and_non_policy_files_ignored if {
	library := rule.report with input as regal.parse_module("policy/lib/test.rego", `
		package test

		import rego.v1

		deny contains "failure" if {
			input.test
		}
	`)
	test := rule.report with input as regal.parse_module("policy/release/test_test.rego", `
		package test

		import rego.v1

		deny contains "failure" if {
			input.test
		}
	`)
	other := rule.report with input as regal.parse_module("other/test.rego", `
		package test

		import rego.v1

		deny contains "failure" if {
			input.test
		}
	`)
	count(library) == 0
	count(test) == 0
	count(other) == 0
}
