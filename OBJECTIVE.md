# Project Objective

## Purpose

`cwe-mcp` is an open-source, self-hostable MCP server that helps humans and automated systems accurately and consistently classify software vulnerabilities using the Common Weakness Enumeration (CWE) taxonomy.

Its purpose is to identify the underlying weaknesses responsible for reported vulnerabilities and provide explainable recommendations grounded in the authoritative CWE catalog published by MITRE.

## Problem and audience

Mapping vulnerabilities to CWE identifiers requires understanding the underlying weakness, the relationships between weaknesses, appropriate levels of abstraction and MITRE's vulnerability mapping guidance.

General-purpose language models relying on their internal knowledge can produce incorrect, overly broad, inconsistent or fabricated mappings.

`cwe-mcp` serves:

- Security engineers investigating and documenting vulnerabilities.
- Automated application security and source code review systems.
- AI agents performing security reviews.
- Individuals seeking to understand and classify reported vulnerabilities.

These users need recommendations they can understand, verify and incorporate into their existing workflows.

## Desired outcomes

- **Accurate classification.** Identify the most specific applicable weakness supported by the available evidence.
- **Explainable recommendations.** Describe why each recommended CWE applies, referencing authoritative catalog entries and the catalog version used.
- **Meaningful uncertainty.** Distinguish alternative interpretations from independent, coexisting weaknesses. Abstain when necessary and identify what additional information would resolve the ambiguity.
- **Accessible knowledge.** Enable users and automated systems to retrieve and search authoritative CWE information independently of classification.
- **Measurable improvement.** Demonstrate greater accuracy and consistency than asking a general-purpose language model to select CWE identifiers directly.
- **Straightforward adoption.** Make the service easy to deploy, operate and integrate into existing security workflows.

## Direction

MCP is the primary integration surface. Command-line tools and an optional public web interface make the same classification capabilities accessible outside MCP workflows.

The project combines authoritative knowledge retrieval with AI reasoning and deterministic validation. The CWE catalog and its mapping guidance remain the source of truth.

The project should remain independently deployable, operationally simple and suitable for self-hosting. Operators explicitly control whether anonymous web-based classification is available.

Classification quality should improve through evidence, reproducible evaluation and advances in retrieval and reasoning.

## Scope and non-goals

The project focuses on three closely related capabilities:

- Classifying reported vulnerabilities.
- Retrieving authoritative CWE information.
- Searching and navigating the CWE taxonomy.

The following are outside the project's scope:

- Vulnerability discovery and scanning.
- Autonomous security reviews.
- Vulnerability exploitation.
- CVE management.
- CVSS scoring.
- General-purpose security knowledge management.
- Multi-user SaaS operation.
- Hosting or running inference models.

The project complements security tools and reviewers by helping them classify their findings.

## Guiding principles

1. **Authority over recollection.** Ground recommendations in MITRE's published catalog and mapping guidance. Never fabricate identifiers.
2. **Root cause over consequence.** Identify the weakness responsible for a vulnerability rather than merely describing its impact.
3. **Specificity supported by evidence.** Prefer precise mappings without inventing details to justify them.
4. **Honest uncertainty.** An explicit inability to classify is preferable to an unsupported recommendation.
5. **Verifiable explanations.** Make recommendations independently understandable and reviewable.
6. **Privacy by default.** Protect submitted information, disclose external processing and avoid retaining sensitive submissions.
7. **Evidence-driven improvement.** Evaluate classification quality independently of interfaces and conventional software correctness.
8. **Simplicity.** Keep deployment, operation and maintenance proportional to the problem being solved.
