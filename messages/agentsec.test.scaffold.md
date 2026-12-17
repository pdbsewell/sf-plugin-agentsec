# summary

Generate defensive Apex @isTest (System.runAs) security test scaffolds for agent-callable Apex classes.

# description

Scans @InvocableMethod and @AuraEnabled Apex classes and generates ready-to-customize Salesforce @isTest classes verifying sharing/CRUD/FLS isolation via System.runAs, blank/invalid input rejection, and idempotency/duplicate prevention for mutating actions. Runs in dry-run preview mode unless --write is supplied.

# examples

- <%= config.bin %> <%= command.id %> --project-dir ~/code/capstone
- <%= config.bin %> <%= command.id %> --project-dir ~/code/capstone --class GetOrderStatus --write --output-dir ~/code/capstone/.agentsec/apex-security-tests

# flags.project-dir.summary

Salesforce DX project root directory (defaults to current working directory).

# flags.apex-dir.summary

Directory containing Apex .cls files (defaults to --project-dir).

# flags.class.summary

Filter scaffold generation to specific Apex class name(s) (repeatable).

# flags.output-dir.summary

Destination directory for generated *SecurityTest.cls files (defaults to <project-dir>/.agentsec/apex-security-tests).

# flags.write.summary

Write the generated .cls and .cls-meta.xml files to --output-dir (defaults to dry-run preview).

# flags.overwrite.summary

Overwrite existing *SecurityTest.cls files if they already exist in --output-dir.
