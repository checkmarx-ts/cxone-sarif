import hashlib
from cxone_sarif.utils import AllResultsCache, CachedResultType, normalize_file_uri
from cxone_sarif.run_factory import RunFactory
from cxone_api import CxOneClient
from cxone_sarif.utils import SeverityTranslator
from sarif_om import (
    Run,
    ReportingDescriptor,
    MultiformatMessageString,
    Result,
    Message,
    Location,
    Region,
    PhysicalLocation,
    ArtifactLocation,
    RunAutomationDetails,
    Tool,
    ToolComponent,
)


class SecretsRun(RunFactory):

    @staticmethod
    def get_tool_guid() -> str:
        return "5c6031ce-338d-40a1-90b7-b27a342b55d9"

    @staticmethod
    def make_vuln_id(rule_id: str, file_name: str, snippet: str) -> str:
        """Returns a lowercase hex encoded SHA-256 hash of the rule ID, file name and snippet."""
        digest = hashlib.sha256()
        for value in (rule_id, file_name, snippet):
            # Length-prefix each value so differing field boundaries cannot collide.
            encoded = (value or "").encode("utf-8")
            digest.update(len(encoded).to_bytes(8, "big"))
            digest.update(encoded)
        return digest.hexdigest()

    @staticmethod
    def __make_viewer_uri(
        display_endpoint: str,
        project_id: str,
        scan_id: str,
    ) -> str:
        return (
            display_endpoint.rstrip("/") + f"/supply-chain/{project_id}/{scan_id}/2ms"
        )

    @staticmethod
    async def factory(
        client: CxOneClient,
        project_id: str,
        scan_id: str,
        platform: str,
        version: str,
        all_results_cache: AllResultsCache,
        organization: str,
        info_uri: str,
    ) -> Run:

        results = []
        rules = {}
        errors = []

        async for result in await all_results_cache.results_by_type(
            CachedResultType.SECRETS
        ):
            if result.get("state", "") == "NOT_EXPLOITABLE":
                continue

            viewer_uri = SecretsRun.__make_viewer_uri(
                client.display_endpoint,
                project_id,
                scan_id,
            )

            vuln_data = result.get("data", {})

            vuln_id = SecretsRun.make_vuln_id(
                vuln_data.get("ruleId"),
                vuln_data.get("fileName"),
                vuln_data.get("snippet"),
            )
            pascal_vuln_name = SecretsRun.make_pascal_case_identifier(
                vuln_data.get("ruleName")
            )

            if vuln_id not in rules.keys():
                rules[vuln_id] = ReportingDescriptor(
                    id=vuln_id,
                    name=pascal_vuln_name,
                    full_description=MultiformatMessageString(
                        text=vuln_data.get("ruleDescription"),
                        markdown=vuln_data.get("ruleDescription"),
                    ),
                    help=MultiformatMessageString(
                        text=f"{vuln_data.get('remediation', '')} {vuln_data.get('remediationAdditional', '')}".lstrip(),
                        markdown=f"{vuln_data.get('remediation', '')} {vuln_data.get('remediationAdditional', '')} [View in CheckmarxOne]({viewer_uri})".lstrip(),
                    ),
                    help_uri=viewer_uri,
                    properties={
                        "security-severity": SeverityTranslator.translate_severity_to_level(
                            result.get("severity")
                        )
                    },
                )

            results.append(
                Result(
                    message=Message(
                        text=vuln_data.get("ruleDescription"),
                        markdown=vuln_data.get("ruleDescription"),
                    ),
                    rule_id=vuln_id,
                    locations=[
                        Location(
                            physical_location=PhysicalLocation(
                                artifact_location=ArtifactLocation(
                                    uri=normalize_file_uri(
                                        vuln_data.get("fileName", "")
                                    )
                                ),
                                region=Region(start_line=vuln_data.get("line", 1)),
                            )
                        )
                    ],
                    hosted_viewer_uri=viewer_uri,
                    partial_fingerprints={
                        "vulnId": vuln_id,
                        "snippet": vuln_data.get("snippet"),
                        "location": normalize_file_uri(vuln_data.get("fileName", "")),
                    },
                    level=RunFactory.translate_severity_to_level(
                        result.get("severity")
                    ),
                    properties={
                        "severity": result.get("severity"),
                        "id": result.get("id"),
                        "alternateId": result.get("alternateId"),
                        "similarityId": result.get("similarityId"),
                        "state": result.get("state"),
                        "status": result.get("status"),
                        "firstFoundAt": result.get("firstFoundAt"),
                        "firstScanId": result.get("firstScanId"),
                    },
                )
            )

        driver = ToolComponent(
            name="CheckmarxOne-Secrets Scan",
            guid=SecretsRun.get_tool_guid(),
            product_suite=platform,
            full_name=f"Checkmarx Secrets {version}",
            short_description=MultiformatMessageString(
                text="Scans for embedded secrets."
            ),
            semantic_version=version,
            information_uri=info_uri,
            organization=organization,
            rules=[r for r in rules.values()],
            notifications=errors,
        )

        tool = Tool(driver=driver)

        return Run(
            tool=tool,
            results=results,
            automation_details=RunAutomationDetails(
                description=Message(
                    text="Secrets detected with CheckmarxOne Secrets Scanner"
                ),
                id=RunFactory.make_run_id(project_id, scan_id),
                guid=scan_id,
                correlation_guid=project_id,
            ),
            column_kind="unicodeCodePoints",
        )
