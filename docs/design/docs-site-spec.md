<!-- The owner's specification for a documentation website, drafted with ChatGPT and given to the cdexp principal
on 2026-12-05. Kept as given; the decisions taken on it are recorded with the work. -->

Cloud Disk Explorer — Documentation Platform Engineering Proposal

1. Objective

Implement a comprehensive, professionally presented, independently hosted documentation platform for Cloud Disk Explorer (cdexp), using Docusaurus and Microsoft Azure.

The documentation platform shall become the authoritative source for:

* Product capabilities and supported features.
* Installation and configuration.
* End-user help and usage instructions.
* Command-line interface reference.
* Programmatic API reference.
* Tutorials and practical examples.
* Supported filesystems, archives, encryption mechanisms and storage providers.
* Architecture and technical design.
* Security considerations and trust boundaries.
* Performance characteristics and limitations.
* Troubleshooting.
* Developer and contributor documentation.
* Release notes and version-specific documentation.

The platform must remain consistent with the project’s FOSS philosophy, security engineering standards, release integrity requirements and agent-assisted development model.

2. Architectural Decisions

Component	Selected technology
Documentation framework	Docusaurus
Hosting platform	Azure Static Web Apps
Custom domain	Existing project-owned domain, to be supplied
TLS	Azure-managed certificate
Documentation source	Markdown and MDX
Source control	Existing CloudDiskExplorer GitHub repository
CI/CD	GitHub Actions
Infrastructure as code	Azure Bicep
Search	Self-contained local search
Architecture diagrams	Mermaid
Python API reference	Generated from source
CLI reference	Generated from actual CLI definitions
REST API reference	Scalar, if applicable
Documentation methodology	Diátaxis
Release versioning	Docusaurus native versioning
AI consumption	Raw Markdown and generated LLM-friendly indexes

Docusaurus is the selected framework. Alternative documentation frameworks need not be evaluated unless a material implementation blocker is identified.

3. Design Principles

3.1 Documentation as Code

Documentation shall be treated as an integral component of the software product, not as a separately maintained website.

Documentation must:

* Reside within the existing CloudDiskExplorer repository.
* Be subject to the same pull request, review and change-control processes as application code.
* Be updated alongside changes to public interfaces and supported capabilities.
* Be reproducibly generated from a clean repository checkout.
* Remain editable using ordinary text editors and AI coding agents.
* Avoid proprietary authoring formats and commercial documentation service dependencies.

3.2 Single Source of Truth

Where information can be reliably extracted from the application, it should be generated rather than manually duplicated.

Examples include:

* CLI commands, subcommands, arguments and options.
* Default configuration values.
* Environment variables.
* Public Python classes, methods and functions.
* Supported filesystem implementations.
* Supported archive formats.
* Supported encryption mechanisms.
* Supported storage providers.
* Error and exit codes.
* Platform compatibility.

The engineering agent shall inspect the existing codebase to determine appropriate authoritative sources.

Generated documentation must not imply support for functionality that is experimental, incomplete, disabled or otherwise unavailable in the corresponding release.

3.3 Minimal Operational Footprint

The documentation website should be entirely static wherever practical.

Avoid introducing:

* Persistent application servers.
* Databases.
* Kubernetes clusters.
* Dedicated virtual machines.
* Always-running containers.
* Commercial search subscriptions.
* Unnecessary Azure Functions.
* Proprietary documentation management services.

The intended result is a low-cost, low-maintenance documentation service.

4. Azure Architecture

Deploy the production documentation website using Azure Static Web Apps.

4.1 Proposed Resources

* Dedicated Azure resource group for documentation infrastructure.
* Azure Static Web Apps resource.
* Existing project-owned custom domain.
* Azure-managed TLS certificate.
* GitHub Actions deployment integration.
* Azure Cost Management budget and alerts where practical.

Do not create a new DNS zone or transfer the existing domain unless explicitly authorized.

The existing DNS provider should be retained wherever possible.

4.2 Hosting Tier

Evaluate the Azure Static Web Apps Free tier first.

Use a paid tier only if a documented technical requirement cannot be satisfied by the Free tier.

Before provisioning, verify current Azure limits concerning:

* Custom domains.
* Managed certificates.
* Deployment artifact size.
* Bandwidth.
* Preview environments.
* Individual file size.
* Deployment frequency.
* Authentication and deployment mechanisms.

Document the expected recurring Azure cost.

Do not assume a paid service is required simply because the website is intended for production use.

4.3 Infrastructure as Code

Define Azure infrastructure using Bicep.

The deployment should be parameterized for:

* Azure subscription.
* Resource group.
* Deployment region.
* Static Web Apps resource name.
* Hosting tier.
* Custom domain.
* Environment.
* Resource tags.

Infrastructure deployment must be repeatable and idempotent.

Document any unavoidable manual steps, particularly DNS ownership validation and custom domain activation.

Do not hard-code subscription identifiers, credentials or domain-specific secrets into source control.

4.4 Deployment Architecture

The intended deployment flow is:

CloudDiskExplorer GitHub Repository
                |
                v
         GitHub Actions
                |
                +-- Generate CLI reference
                +-- Generate API reference
                +-- Generate capability matrices
                +-- Validate documentation
                +-- Test documented examples
                +-- Build Docusaurus
                +-- Scan generated artifacts
                |
                v
       Static HTML/CSS/JS
                |
                v
       Azure Static Web Apps
                |
                v
       Existing Custom Domain
          HTTPS / Managed TLS

No server-side application runtime should be necessary for ordinary documentation consumption.

5. Documentation Information Architecture

Adopt the Diátaxis methodology, distinguishing between:

* Tutorials: learning-oriented material.
* How-to guides: task-oriented material.
* Reference: authoritative technical information.
* Explanations: architecture, concepts and design rationale.

The following is a proposed logical structure, subject to reconciliation with the existing repository:

website/
├── docusaurus.config.ts
├── sidebars.ts
├── package.json
├── package-lock.json
├── docs/
│   ├── introduction/
│   ├── getting-started/
│   ├── installation/
│   ├── tutorials/
│   ├── user-guide/
│   ├── how-to/
│   ├── examples/
│   ├── reference/
│   │   ├── cli/
│   │   ├── python-api/
│   │   ├── configuration/
│   │   ├── environment-variables/
│   │   ├── filesystems/
│   │   ├── archive-formats/
│   │   ├── encryption/
│   │   ├── storage-providers/
│   │   └── exit-codes/
│   ├── architecture/
│   ├── security/
│   ├── performance/
│   ├── limitations/
│   ├── troubleshooting/
│   ├── contributing/
│   └── release-notes/
├── src/
├── static/
├── scripts/
├── versioned_docs/
├── versioned_sidebars/
└── versions.json
infra/
└── documentation/
    ├── main.bicep
    └── parameters.example.json
.github/
└── workflows/
    ├── documentation-ci.yml
    └── documentation-deploy.yml

This structure is illustrative rather than prescriptive. Inspect the existing documentation and repository layout before introducing new directories.

Avoid unnecessary duplication or migration of existing content.

6. Website User Experience

The website should present Cloud Disk Explorer as a mature technical software product.

Required features

* Responsive desktop and mobile layouts.
* Light and dark themes.
* Persistent navigation sidebar.
* Page-level table of contents.
* Full-text documentation search.
* Version selector.
* Syntax-highlighted code blocks.
* Copy-to-clipboard functionality.
* Breadcrumb navigation.
* GitHub repository links.
* Edit-this-page links.
* Accessible navigation and typography.
* Mermaid diagram rendering.
* Stable, human-readable URLs.
* Appropriate metadata, sitemap and canonical URLs.
* Useful custom 404 page.

Landing page

The landing page should communicate:

* What Cloud Disk Explorer is.
* Which problems it solves.
* Why remote disk exploration differs from traditional disk acquisition.
* Supported platforms and major capabilities.
* How to install and begin using the product.
* Where to find technical reference documentation.
* Where to obtain official releases.
* Where to report issues or contribute.

Use existing project branding where available.

Avoid generic marketing claims, invented performance benchmarks or unsupported capability assertions.

7. Automated Reference Generation

7.1 CLI Reference

Generate CLI documentation directly from the authoritative command definitions or argument parser.

Include, where applicable:

* Command hierarchy.
* Command syntax.
* Positional arguments.
* Optional arguments.
* Accepted values.
* Default values.
* Required parameters.
* Mutually exclusive options.
* Environment variable equivalents.
* Exit codes.
* Representative usage examples.

The generation process must be deterministic and must not require access to production infrastructure, credentials or remote disk images.

7.2 Python API Reference

Evaluate an appropriate FOSS Python API documentation generator, such as:

* Sphinx autodoc.
* Griffe.
* pdoc.
* An equivalent maintained source-introspection or static-analysis tool.

Prefer an implementation that produces Docusaurus-compatible Markdown or MDX while preserving:

* Module hierarchy.
* Public interfaces.
* Function signatures.
* Type annotations.
* Parameter descriptions.
* Return values.
* Exceptions.
* Docstrings.
* Usage examples.
* Source-code references.

Prefer static source analysis where feasible. Avoid importing modules solely for documentation generation when imports could trigger side effects or require unavailable dependencies.

Docusaurus shall remain the primary documentation presentation framework.

7.3 REST API Reference

If Cloud Disk Explorer exposes a REST API, generate its reference from the authoritative OpenAPI specification.

Evaluate the FOSS Scalar API reference component for integration into Docusaurus.

Do not introduce a REST API or fabricate an OpenAPI specification merely to satisfy this proposal.

Interactive API execution must not expose credentials or automatically send requests to production infrastructure.

7.4 Capability Matrices

Generate authoritative support matrices wherever reliable implementation metadata exists.

Potential matrices include:

* Host operating systems and CPU architectures.
* Filesystem support.
* Archive format support.
* Encryption support.
* Volume management support.
* Cloud storage provider support.
* Remote access protocol support.
* Read-only versus write capabilities.
* Experimental versus stable functionality.

Clearly distinguish implemented, partially implemented, experimental, planned and unsupported features.

8. Documentation Search

Implement local, self-contained full-text search using a maintained Docusaurus-compatible FOSS search plugin or Pagefind integration.

Search should:

* Index generated documentation.
* Support technical terminology and command names.
* Index code examples where practical.
* Respect documentation version boundaries.
* Require no external API keys.
* Require no paid search subscription.
* Avoid transmitting user search queries to third parties.

Validate search behavior against representative technical queries.

9. Documentation Versioning

Use Docusaurus native documentation versioning.

Development documentation

Documentation corresponding to the active development branch should be explicitly labeled as unreleased or development documentation.

It must not be confused with documentation for the latest stable release.

Released documentation

For each supported software release:

* Generate documentation from the corresponding release commit.
* Associate documentation with the exact software version.
* Record the source commit identifier.
* Preserve the applicable API and CLI reference.
* Preserve the corresponding capability matrices.
* Prevent later development changes from silently modifying historical release documentation.

The default documentation version should normally correspond to the latest stable software release.

Define a retention policy that balances historical documentation availability against Azure hosting and artifact-size constraints.

Any pruning of historical documentation must be deliberate and documented.

10. Release Integrity and Supply Chain Security

Cloud Disk Explorer’s existing signed-release architecture must be considered when designing documentation publication.

10.1 Commit Identity

Versioned documentation must be generated from the same source commit as the corresponding software release.

The documentation workflow must verify the relationship between:

* Release version.
* Git tag.
* Resolved Git commit.
* Software release manifest.
* Documentation build source.
* Documentation artifact identity.

Do not rely solely on matching version strings or the independent existence of a signed Git tag.

10.2 Documentation Artifact Integrity

Evaluate extending the existing release manifest to include:

* Documentation archive filename.
* Documentation archive SHA-256 digest.
* Source commit identifier.
* Documentation version.
* Documentation build tool versions.
* Relevant build dependency metadata.

Where compatible with the existing signing architecture, include documentation artifact integrity information within the signed release manifest.

Do not introduce a separate signing mechanism unnecessarily.

Do not access production signing keys during initial implementation or testing.

Use synthetic artifacts and disposable test keys for validation.

10.3 Offline Documentation

Produce a downloadable static HTML documentation archive as an optional software release artifact.

Evaluate whether the generated documentation can operate directly from the local filesystem or requires a lightweight local HTTP server.

Offline documentation should preserve, where practical:

* Navigation.
* Search.
* Diagrams.
* Code examples.
* API references.
* Version identification.

Do not claim that offline documentation works until tested with network access disabled.

10.4 Dependency Security

The documentation build introduces a Node.js dependency ecosystem into the project.

Apply appropriate supply chain controls:

* Commit the dependency lockfile.
* Use deterministic dependency installation.
* Pin CI actions to immutable commit SHAs.
* Review dependencies and transitive dependencies.
* Scan for known vulnerabilities.
* Minimize unnecessary plugins.
* Restrict CI token permissions.
* Prevent untrusted pull requests from accessing deployment credentials.
* Avoid unreviewed remote scripts.
* Generate dependency inventory or SBOM information where practical.

Review MDX content as executable build input rather than assuming all documentation is inert text.

11. Website Security and Privacy

The production documentation website should not require user accounts or collect personal information for ordinary usage.

Default requirements:

* HTTPS enforcement.
* No third-party advertising.
* No tracking pixels.
* No unnecessary analytics.
* No external font dependencies where practical.
* No unnecessary third-party JavaScript.
* No externally hosted search service.
* No secrets in generated documentation.
* No exposure of internal development infrastructure.
* Appropriate Content Security Policy.
* Appropriate HTTP security headers.
* Restricted deployment permissions.

Evaluate the following headers against actual Docusaurus functionality and Azure Static Web Apps capabilities:

* Content-Security-Policy.
* Strict-Transport-Security.
* X-Content-Type-Options.
* Referrer-Policy.
* Permissions-Policy.
* Frame embedding restrictions.

Do not blindly apply a security header configuration that breaks navigation, search or diagram rendering.

Validate the final production configuration.

12. AI Agent Accessibility

Documentation should be equally consumable by humans and automated coding agents.

Provide:

* Human-readable HTML.
* Raw Markdown source.
* A generated llms.txt index.
* An optional generated llms-full.txt aggregate.
* Stable links to individual reference pages.
* Explicit version identifiers.
* Source-code references where appropriate.

AI-oriented documentation artifacts should be generated from the same authoritative source as the website.

Avoid maintaining a separate manually authored AI documentation corpus.

The AI documentation index should prioritize:

* Installation.
* CLI reference.
* Public API reference.
* Supported capabilities.
* Configuration.
* Limitations.
* Error handling.
* Security considerations.
* Representative examples.

Treat llms.txt as an interoperability convenience rather than an established security control or universally supported standard.

13. CI/CD Requirements

13.1 Pull Request Validation

Documentation CI should run on relevant changes to documentation, application interfaces and build infrastructure.

Validation should include:

* Reference generation.
* Markdown and MDX validation.
* Broken internal link detection.
* Docusaurus production build.
* Generated reference consistency checks.
* Dependency security checks.
* Secret scanning.
* Representative documentation example tests.
* Search index generation.
* Artifact inspection.

External link checking should be handled in a manner that does not make ordinary builds unreliable because of unrelated third-party outages.

13.2 Preview Deployments

Evaluate Azure Static Web Apps preview environments for pull requests.

Preview environments must:

* Be clearly identified as non-production.
* Avoid exposing confidential or unreleased information.
* Not receive production credentials.
* Not automatically deploy untrusted fork contributions using privileged workflows.
* Be cleaned up when no longer needed.

Preview deployment is desirable but not a prerequisite if it requires disproportionate cost or introduces material security risk.

13.3 Production Deployment

Production deployment should occur only through an authorized GitHub Actions workflow.

Prefer short-lived federated credentials wherever supported by the actual deployment mechanism.

If Azure Static Web Apps requires a deployment token:

* Store it in a protected GitHub environment secret.
* Restrict workflow access.
* Prevent exposure to untrusted pull requests.
* Document rotation and revocation procedures.

Production deployment must not occur simply because an unreviewed branch contains documentation changes.

Define a rollback procedure based on previously verified documentation artifacts or trusted source commits.

14. Documentation Quality Enforcement

Integrate documentation quality into normal engineering workflows.

Changes to the following should trigger documentation impact assessment:

* Public CLI interfaces.
* Public Python APIs.
* Configuration schemas.
* Supported formats.
* Storage providers.
* Security boundaries.
* Installation procedures.
* Dependencies affecting users.
* Error handling.
* Breaking changes.

Where practical, test examples using synthetic disk images, fixtures and disposable resources.

Do not require production credentials or customer data to validate documentation.

Update repository-level agent guidance, including CLAUDE.md or equivalent files, to establish documentation maintenance expectations for future engineering agents.

Generated reference files must be clearly identified as generated artifacts and must not be manually edited.

15. Implementation Phases

Phase 0 — Repository Assessment

* Inspect the existing repository structure.
* Inventory current documentation.
* Identify authoritative CLI and API definitions.
* Inspect existing release and signing workflows.
* Identify reusable documentation and test infrastructure.
* Evaluate current Docusaurus and Azure Static Web Apps requirements.
* Identify architectural conflicts and implementation risks.

Produce a concise implementation plan before making significant structural changes.

Phase 1 — Docusaurus Foundation

* Establish the Docusaurus project.
* Configure navigation, themes and branding.
* Integrate existing documentation.
* Establish local development commands.
* Implement local search.
* Enable Mermaid.
* Configure production static builds.

Phase 2 — Automated Documentation

* Implement CLI reference generation.
* Implement Python API reference generation.
* Implement capability matrix generation where feasible.
* Establish documentation validation.
* Add executable documentation example tests.
* Generate AI-consumable documentation indexes.

Phase 3 — Azure Infrastructure

* Implement Bicep infrastructure definitions.
* Configure Azure Static Web Apps.
* Establish deployment workflows.
* Validate security headers.
* Prepare custom domain configuration.
* Document DNS and certificate activation requirements.
* Establish cost expectations.

Phase 4 — Release Integration

* Integrate documentation versioning.
* Bind documentation builds to exact release commits.
* Produce downloadable documentation artifacts.
* Evaluate signed release manifest integration.
* Implement regression tests for documentation integrity.

Phase 5 — Production Readiness

* Validate desktop and mobile presentation.
* Validate accessibility.
* Validate search.
* Validate documentation version switching.
* Validate offline documentation.
* Validate security configuration.
* Validate deployment and rollback.
* Document ongoing maintenance procedures.

16. Acceptance Criteria

The implementation is considered production-ready when:

* [ ]	Docusaurus builds successfully from a clean checkout.
* [ ]	Existing documentation has been preserved or appropriately migrated.
* [ ]	The documentation website is responsive and accessible.
* [ ]	Local search works without external services.
* [ ]	CLI documentation is generated from authoritative source definitions.
* [ ]	Python API documentation accurately reflects public interfaces.
* [ ]	Documentation distinguishes supported and experimental capabilities.
* [ ]	Documentation versions correspond to identifiable software releases.
* [ ]	Release documentation is bound to the correct source commit.
* [ ]	Documentation generation is integrated into CI.
* [ ]	Azure infrastructure is defined using Bicep.
* [ ]	Deployment permissions follow least-privilege principles.
* [ ]	Production hosting requires no continuously running application server.
* [ ]	The custom domain serves the website over HTTPS.
* [ ]	Security headers have been validated.
* [ ]	No credentials or sensitive infrastructure details appear in published artifacts.
* [ ]	AI-consumable documentation indexes are generated.
* [ ]	Offline documentation behavior has been tested.
* [ ]	Hosting costs and operational limits are documented.
* [ ]	Deployment rollback procedures are documented.
* [ ]	Future engineering agents have explicit documentation maintenance instructions.

17. Reference Resources

* Docusaurus: https://docusaurus.io/
* Docusaurus source: https://github.com/facebook/docusaurus
* Azure Static Web Apps: https://learn.microsoft.com/en-us/azure/static-web-apps/
* Azure Bicep: https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/
* Diátaxis: https://diataxis.fr/
* Mermaid: https://mermaid.js.org/
* Pagefind: https://pagefind.app/
* Scalar: https://github.com/scalar/scalar
* Griffe: https://github.com/mkdocstrings/griffe
* Sphinx: https://www.sphinx-doc.org/
* pdoc: https://pdoc.dev/
* LLM documentation index convention: https://llmstxt.org/

18. Instructions to the Lead Engineering Agent

Use this proposal as architectural direction, not as a mandate to introduce every listed component regardless of necessity.

Begin by inspecting the actual CloudDiskExplorer repository and identifying the smallest maintainable implementation that satisfies the objectives.

Preserve existing architectural conventions, security controls, release integrity guarantees and development workflows.

Where a requirement conflicts with the existing architecture, document the conflict and propose a resolution rather than silently weakening the requirement.

Verify the current maintenance status, licensing, compatibility and security characteristics of selected dependencies before adopting them.

Favor straightforward, maintainable FOSS implementations over elaborate custom integrations.

Do not fabricate documentation for unimplemented functionality.

Do not provision billable Azure resources, modify production DNS, access production signing keys or publish production documentation without explicit authorization.

The existing custom domain and target Azure subscription details will be supplied separately.

The intended end state is an authoritative, versioned, searchable, security-conscious documentation platform that evolves automatically alongside Cloud Disk Explorer and remains inexpensive to operate.
