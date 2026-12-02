export type Finding={id:string;title:string;severity:string;confidence:string;evidence:string;recommendation:string};
export type CommonFindingLocation={kind:"url";value:string}|{kind:"file";path:string;line?:number};
export type CommonSecurityFinding={finding_id:string;check_id:string;source:"website"|"repository";target:string;location:CommonFindingLocation;title:string;category:string;severity:string;confidence:string;validation_state:"observed"|"suspected"|"validated"|"inconclusive"|"not_observed"|"not_tested";evidence:string;impact:string|null;preconditions:string[];remediation:string;scanner_version:string;scope_id:string|null;observed_at?:string};
export type Page={url:string;status_code?:number|null;title?:string|null;links:string[];scripts:string[];stylesheets:string[];images:string[];metadata:Record<string,string>};
export type PageEdge={source:string;target:string};
export type ScanHistoryItem={id:string;requested_url:string;final_url:string;title:string|null;status_code:number;scanned_at:string};
export type RouteReference={url:string;line:number;confidence:"high"|"medium"|"low";context:string;dynamic_template_prefix:boolean;evidence:string;method?:string};
export type LibraryEvidence={name:string;confidence:string;evidence:string;offset:number};
export type SourceMapReference={reference:string;line:number};
export type ScriptAnalysis={url:string;bytes_analyzed?:number;line_count?:number;routes?:string[];route_references?:RouteReference[];possible_libraries?:string[];library_evidence?:LibraryEvidence[];source_mapping_url_reference?:boolean;source_map_references?:SourceMapReference[];method?:string;limitations?:string;error?:string};
export type ScanResult={id:string;requested_url:string;final_url:string;scope_paths:string[];target_id?:string|null;crawl_complete?:boolean|null;crawl_queued_remaining?:number;crawl_incomplete_reasons?:string[];status_code:number;scanned_at:string;title?:string|null;description?:string|null;headers:Record<string,string>;technologies:{name:string;confidence:string;evidence:string}[];assets:{kind:string;url:string}[];page:Page;pages:Page[];edges:PageEdge[];findings:Finding[];security_findings?:CommonSecurityFinding[];js_analysis:ScriptAnalysis[];notes:string[];reconstruction?:Record<string,string>|null};

export type RepositoryFinding={id:string;category:string;title:string;severity:string;confidence:string;path:string;line:number;validation_state:"suspected";evidence:string;recommendation:string};
export type RepositoryRoute={method:string;path:string;source_path:string;line:number;syntax:string};
export type DependencyRecord={name:string;ecosystem:string;source_path:string;source_type:string;version_constraint?:string|null;resolved_version?:string|null;dependency_group:string};
export type RepositoryReportHistoryItem={report_id:string;repository:string;scanned_at:string;source_commit:string|null;files_scanned:number;finding_count:number;dependency_count:number;truncated:boolean};
export type RepositoryReport={report_id?:string;scanned_at?:string;repository:string;scanner_version:string;findings:RepositoryFinding[];security_findings?:CommonSecurityFinding[];route_inventory?:RepositoryRoute[];route_count?:number;route_inventory_truncated?:boolean;dependency_inventory:DependencyRecord[];dependency_count:number;dependency_inventory_truncated:boolean;files_scanned:number;bytes_scanned:number;skipped_files:number;truncated:boolean;limitations:string[];source?:{provider:string;full_name:string;requested_ref:string|null;default_branch?:string|null;commit_sha:string;archive_bytes:number}};


export type AdvisoryReport={provider:string;packages_checked:number;packages_with_advisories:number;advisory_matches:number;results:{package:string;ecosystem:string;version:string;advisory_count:number;truncated:boolean;advisories:{id:string;summary:string;aliases:string[];modified:string|null;published:string|null;references:string[]}[]}[];limitations:string[]};


export type AuthorizedTarget={target_id:string;hostname:string;ports:number[];scope_paths:string[];verified_at:string;expires_at:string};
export type TargetChallenge={challenge_id:string;hostname:string;record_name:string;record_type:"TXT";record_value:string;ports:number[];scope_paths:string[];expires_at:string;instructions:string};

export type BrowserJobStatus="queued"|"running"|"completed"|"failed"|"cancelled";
export type BrowserJob={
 job_id:string;target_id:string|null;url:string;scope_paths:string[];max_requests:number;
 status:BrowserJobStatus;created_at:string;updated_at:string;started_at:string|null;
 finished_at:string|null;error_code:string|null;result?:BrowserRenderResult;
};
export type BrowserRenderResult={
 engine:string;target_url:string;final_url:string;navigation_status:number|null;
 navigation_error_type:string|null;title:string;
 dom:{title:string;description:string;headings:{level:number;text:string}[];links:{text:string;url:string}[];images:{url:string;alt:string;width:number;height:number}[];stylesheetLinks:string[];scriptLinks:string[];landmarks:{main:number;navigation:number;header:number;footer:number};styles:Record<string,{color:string;backgroundColor:string;fontFamily:string;fontSize:string;fontWeight:string;lineHeight:string;display:string}|null>;classSamples:string[];document:{width:number;height:number;viewportWidth:number;viewportHeight:number;characterCount:number}}|null;
 network:{request_count:number;blocked_request_count:number;requests:{url:string;method:string;resource_type:string}[];responses:{url:string;status:number;content_type:string;content_length_declared:number|null}[];failed_requests:{url:string;resource_type:string}[];declared_response_bytes:number;websockets:string[];proxy_connections:number;proxy_denials:number};
 browser_errors:{console_error_count:number;page_error_count:number};limitations:string[];
};


export type AttackSurfaceNodeKind="target"|"scan"|"repository"|"dependency"|"finding"|"host"|"application";
export type AttackSurfaceEdgeConfidence="confirmed"|"inferred";
export type AttackSurfaceNode={id:string;kind:AttackSurfaceNodeKind;label:string;attributes:Record<string,unknown>};
export type AttackSurfaceEdge={source:string;target:string;relationship:string;confidence:AttackSurfaceEdgeConfidence;evidence:string;provenance:string};
export type AttackSurfaceSummary={node_count:number;edge_count:number;nodes_by_kind:Record<string,number>;edges_by_relationship:Record<string,number>;confirmed_edges:number;inferred_edges:number};
export type AttackSurfaceGraph={generated_at:string;nodes:AttackSurfaceNode[];edges:AttackSurfaceEdge[];summary:AttackSurfaceSummary};

export type PriorityBand="critical"|"high"|"medium"|"low"|"informational";
export type RiskPriority={priority_score:number;priority_band:PriorityBand;severity:string;original_severity:string;confidence:string;validation_state:string;exposure:string;asset_importance:string;exploitability:string;persistence_count:number;reasons:string[]};
export type PrioritisedRisk=RiskPriority&{finding:CommonSecurityFinding};

export type FindingExplanation={
 finding_id:string;check_id:string;source:string;target:string;title:string;category:string;
 scan_id?:string;scan_requested_url?:string;scan_target_id?:string|null;scan_scope_paths?:string[];scan_page_limit?:number;scan_crawl_complete?:boolean|null;
 severity:string;confidence:string;validation_state:string;
 status:"confirmed"|"uncertain observation"|"unclassified";status_detail:string;
 what_was_detected:string;where_detected:string;evidence:string;why_it_matters:string;
 potential_impact:string;impact_established:boolean;safe_reproduction:string;
 recommended_remediation:string;how_to_verify_the_fix:string;priority:RiskPriority;
};

export type SecurityPosture={
 generated_at:string;verified_assets:number;scanned_assets:number;repository_analyses:number;
 open_findings:number;findings_by_severity:Record<string,number>;
 high_priority_risks:PrioritisedRisk[];last_successful_scan:string|null;scan_count:number;
 drift:{available:boolean;baseline_scan_id?:string;current_scan_id?:string;baseline_scanned_at?:string;current_scanned_at?:string;new_findings?:number;resolved_findings?:number;persistent_findings?:number;changed_findings?:number;reason?:string};
 unavailable_metrics:string[];
};

export type ScanComparison={
 baseline_scan_id:string;current_scan_id:string;baseline_scanned_at:string;current_scanned_at:string;
 new:{fingerprint:string;finding:CommonSecurityFinding}[];
 resolved:{fingerprint:string;finding:CommonSecurityFinding}[];
 persistent:{fingerprint:string;finding:CommonSecurityFinding}[];
 changed:{fingerprint:string;finding:CommonSecurityFinding;previous:CommonSecurityFinding;changes:{attribute:string;previous:unknown;current:unknown}[]}[];
 reopened:{fingerprint:string;finding:CommonSecurityFinding}[];
 uncertain:{fingerprint:string;finding:CommonSecurityFinding;reason:string}[];
 summary:{new:number;resolved:number;persistent:number;changed:number;reopened:number;uncertain:number;current_complete:boolean;baseline_complete:boolean};
};
