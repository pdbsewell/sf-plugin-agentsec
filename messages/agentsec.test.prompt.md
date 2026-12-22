# summary

Generate a hardened, tailored Markdown prompt for handing to a frontier coding agent to execute a comprehensive Agentforce security assessment (read-only).

# description

Inspects your local Salesforce DX project (`.agent` bundles, topics, actions, verification gates, Apex/Flows) and/or an explicitly specified Salesforce org (`-o`, read-only `Organization` environment check, `AiAgent` primary + non-legacy `BotDefinition` fallback, `EmbeddedServiceConfig`, and monitor capability discovery) to emit a staged security assessment prompt. Never initializes a default org in offline mode, omits executable live commands on production or unclassified orgs, serializes discovered metadata inside an `UNTRUSTED DATA` JSON block, and interpolates only strictly validated identifiers into generated commands.

# examples

- Generate an offline assessment prompt from a local Salesforce DX project:

  <%= config.bin %> <%= command.id %> --project-dir . -f ./agentsec-assessment-prompt.md

- Generate an assessment prompt directly from an authenticated sandbox org (no local SFDX project required):

  <%= config.bin %> <%= command.id %> -o my-sandbox -f ./agentsec-assessment-prompt.md

- Combine local SFDX source and org discovery for a specific agent:

  <%= config.bin %> <%= command.id %> --project-dir . --authoring-bundle Order_Helper -o my-sandbox -f ./prompt.md

# flags.project-dir.summary

Salesforce DX project root directory to inspect locally (defaults to current directory).

# flags.authoring-bundle.summary

Limit local bundle discovery to a specific `.agent` authoring bundle name (resolved across all versions before family pruning).

# flags.all-versions.summary

Include older numeric `.agent` bundle versions (default inspects latest version per family).

# flags.target-org.summary

Explicit target Salesforce org alias or username for read-only discovery (never falls back to the CLI default org).

# flags.api-name.summary

Limit org agent discovery to a specific `AiAgent` / `BotDefinition` DeveloperName (requires `-o`).

# flags.dataspace.summary

Optional Data 360 Data Space name for read-only monitor discovery (requires `-o`).

# flags.output.summary

Output path to write the generated Markdown prompt (prints to stdout if omitted).
