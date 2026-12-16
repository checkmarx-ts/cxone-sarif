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

            vuln_data = result.get("data", {})
            vuln_id = vuln_data.get("ruleId")
            pascal_vuln_name = SecretsRun.make_pascal_case_identifier(
                vuln_data.get("ruleName")
            )

            if vuln_id is None:
                SecretsRun._log().warning(
                    "data.ruleId was not provided, skipping result"
                )
                errors.append(
                    ReportingDescriptor(
                        id=vuln_id,
                        name=pascal_vuln_name,
                        short_description=MultiformatMessageString(
                            text=f"Missing rule identifier for result {result.get('id')}"
                        ),
                        full_description=MultiformatMessageString(
                            text=f"A rule identifier was not found for result {result.get('id')}: [{result.get('description'), 'unknown'}] "
                            + "The result was not reported."
                        ),
                    )
                )
                continue
            elif vuln_id not in rules.keys():
                vuln_data.get("ruleName")

                vuln_data.get("remediationAdditional")
                rules[vuln_id] = ReportingDescriptor(
                    id=vuln_id,
                    name=pascal_vuln_name,
                    full_description=MultiformatMessageString(
                        text=vuln_data.get("ruleDescription")
                    ),
                    properties={
                        "security-severity": SeverityTranslator.translate_severity_to_level(
                            result.get("severity")
                        )
                    },
                )

            viewer_uri = SecretsRun.__make_viewer_uri(
                client.display_endpoint,
                project_id,
                scan_id,
            )

            results.append(
                Result(
                    message=Message(
                        text=f"{vuln_data.get('remediation', '')} {vuln_data.get('remediationAdditional', '')} See: {viewer_uri}".lstrip(),
                        markdown=f"{vuln_data.get('remediation', '')} {vuln_data.get('remediationAdditional', '')} [View in CheckmarxOne]({viewer_uri})".lstrip(),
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
