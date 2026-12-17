# summary

Derive an Agentforce security profile YAML from a local .agent bundle.

# description

Parses an Agent Script (.agent) file to infer domain nouns, lookup actions, capabilities, and deep program-model ownership facts so behavioral payloads adapt cleanly to the target agent.

# examples

- <%= config.bin %> <%= command.id %> --authoring-bundle Order_Helper
- <%= config.bin %> <%= command.id %> --agent-file path/to/Order_Helper.agent --output order-helper.profile.yaml

# flags.authoring-bundle.summary

Local authoring bundle name under aiAuthoringBundles/.

# flags.api-name.summary

Agent developer_name to locate in local aiAuthoringBundles/.

# flags.agent-file.summary

Explicit path to a .agent file.

# flags.project-dir.summary

Salesforce DX project root directory (defaults to current working directory).

# flags.output.summary

Write generated profile YAML to this file instead of stdout.
