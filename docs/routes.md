# Page and route directory

[Handbook](README.md)

Search these 281 registered patterns by path, Django route name or source module. Braces mark a value supplied by the app. For example, open a real CVE from the catalog to replace `{cve_id}`. Preserve the trailing slash where shown. Query tabs share a path.

Registration alone does not grant access or identify an allowed HTTP method. Some entries are internal form actions, framework fallbacks or redirects. Signup remains disabled. Use the interface for changes and the [API guide](api.md) for integrations. Keep one-time links private.

| Section | Patterns | Guide |
| --- | ---: | --- |
| [Console](#console) | 25 | [Public pages, analytics, project selection and analyst tools](research.md) |
| [Workspace](#workspace) | 52 | [Accounts, organizations and project pages](workspace.md) |
| [Settings](#settings) | 40 | [Profile, session, MFA, audit and recovery](workspace.md) |
| [Integrations](#integrations) | 49 | [Legacy and v2 API, schema and interactive reference](api.md) |
| [Administration](#administration) | 106 | [Operator pages and Django administration](operations.md) |
| [Background requests](#background-requests) | 9 | [Calls used by dashboard widgets](workspace.md) |

## Console

| Path | Route name | Handler module |
| --- | --- | --- |
| `/` | `home` | `dashboards.views` |
| `/activity` | `activity` | `changes.views` |
| `/analytics/` | `reporting` | `dashboards.reporting.views` |
| `/attention/` | `attention` | `dashboards.workspace` |
| `/attention/{pk}/` | `asset_review` | `dashboards.workspace` |
| `/company/` | `company_overview` | `dashboards.company_analytics` |
| `/company/compare/` | `company_compare` | `dashboards.company_analytics` |
| `/company/kev/` | `company_kev` | `dashboards.company_analytics` |
| `/cve/` | `cves` | `cves.views` |
| `/cve/export/csv` | `cves_export_csv` | `cves.views` |
| `/cve/{cve_id}` | `cve` | `cves.views` |
| `/cve/{cve_id}/changes/{id}` | `change` | `changes.views` |
| `/inventory/` | `assets` | `dashboards.workspace` |
| `/inventory/{batch_id}/` | `asset_batch` | `dashboards.workspace` |
| `/notifications/confirm/{token}/` | `notification_confirm` | `projects.views` |
| `/notifications/stop/{token}/` | `notification_stop` | `dashboards.notify.views` |
| `/notifications/unsubscribe/{token}/` | `notification_unsubscribe` | `projects.views` |
| `/overview/` | `public_overview` | `dashboards.public_overview` |
| `/selection/` | `selection` | `dashboards.selection_views` |
| `/selection/{pk}/` | `selection_rule` | `dashboards.selection_views` |
| `/statistics` | `statistics` | `cves.views` |
| `/vendors/` | `vendors` | `cves.views` |
| `/vendors/load-more/{list_type}/` | `vendors_load_more` | `cves.views` |
| `/vendors/subscribe` | `subscribe` | `cves.views` |
| `/weaknesses/` | `weaknesses` | `cves.views` |

## Workspace

| Path | Route name | Handler module |
| --- | --- | --- |
| `/login/` | `account_login` | `users.views` |
| `/onboarding/` | `onboarding` | `onboarding.views` |
| `/onboarding/search-vendors-products/` | `onboarding_search_vendors_products` | `onboarding.views` |
| `/org/` | `list_organizations` | `organizations.views` |
| `/org/add` | `create_organization` | `organizations.views` |
| `/org/{org_name}` | `edit_organization` | `organizations.views` |
| `/org/{org_name}/audit-logs` | `edit_organization_audit_logs` | `organizations.views` |
| `/org/{org_name}/delete` | `delete_organization` | `organizations.views` |
| `/org/{org_name}/invitation/{key}` | `accept_organization_invitation` | `organizations.views` |
| `/org/{org_name}/members` | `edit_organization_members` | `organizations.views` |
| `/org/{org_name}/members/{member_id}/delete` | `delete_organization_member` | `organizations.views` |
| `/org/{org_name}/members/{member_id}/role` | `update_organization_member_role` | `organizations.views` |
| `/org/{org_name}/notifications/` | `organization_notifications` | `dashboards.notify.views` |
| `/org/{org_name}/projects/` | `list_projects` | `projects.views` |
| `/org/{org_name}/projects/add` | `create_project` | `projects.views` |
| `/org/{org_name}/projects/add/defaults` | `add_default_projects` | `projects.views` |
| `/org/{org_name}/projects/{project_name}` | `project` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/assign-cve-user` | `assign_cve_user` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations` | `automations` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations/add/{trigger_type}/` | `create_automation` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations/{automation}` | `automation_overview` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations/{automation}/configuration` | `automation_configuration` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations/{automation}/delete` | `delete_automation` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations/{automation}/executions` | `automation_executions` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations/{automation}/executions/{execution_id}` | `automation_execution_detail` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/automations/{automation}/executions/{execution_id}/drawer` | `automation_execution_drawer` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/create-cve-comment` | `create_cve_comment` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/delete` | `delete_project` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/delete-cve-comment` | `delete_cve_comment` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/edit` | `edit_project` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/members` | `project_members` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/members/{member_id}/delete` | `delete_project_member` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/members/{member_id}/role` | `update_project_member_role` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/notifications` | `notifications` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/notifications/add` | `create_notification` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/notifications/{notification}` | `edit_notification` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/notifications/{notification}/delete` | `delete_notification` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/notifications/{notification}/resend-confirmation` | `resend_notification_confirmation` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/reports` | `reports` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/reports/{report_id}` | `report` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/subscriptions` | `subscriptions` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/update-cve-comment` | `update_cve_comment` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/update-cve-status` | `update_cve_status` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/vulnerabilities` | `project_vulnerabilities` | `projects.views` |
| `/org/{org_name}/projects/{project_name}/vulnerabilities/export/csv` | `project_vulnerabilities_export_csv` | `projects.views` |
| `/org/{org_name}/tokens` | `edit_organization_tokens` | `organizations.views` |
| `/org/{org_name}/tokens/{token_id}/revoke` | `revoke_organization_token` | `organizations.views` |
| `/org/{org_name}/views/` | `list_views` | `views.views` |
| `/org/{org_name}/views/add/` | `create_view` | `views.views` |
| `/org/{org_name}/views/{view_id}/delete/` | `delete_view` | `views.views` |
| `/org/{org_name}/views/{view_id}/edit/` | `update_view` | `views.views` |
| `/signup/` | `account_signup` | `users.views` |

## Settings

| Path | Route name | Handler module |
| --- | --- | --- |
| `/settings/2fa/` | `mfa_index` | `allauth.mfa.base.views` |
| `/settings/2fa/authenticate/` | `mfa_authenticate` | `allauth.mfa.base.views` |
| `/settings/2fa/reauthenticate/` | `mfa_reauthenticate` | `allauth.mfa.base.views` |
| `/settings/2fa/recovery-codes/` | `mfa_view_recovery_codes` | `allauth.mfa.recovery_codes.views` |
| `/settings/2fa/recovery-codes/download/` | `mfa_download_recovery_codes` | `allauth.mfa.recovery_codes.views` |
| `/settings/2fa/recovery-codes/generate/` | `mfa_generate_recovery_codes` | `allauth.mfa.recovery_codes.views` |
| `/settings/2fa/totp/activate/` | `mfa_activate_totp` | `allauth.mfa.totp.views` |
| `/settings/2fa/totp/deactivate/` | `mfa_deactivate_totp` | `allauth.mfa.totp.views` |
| `/settings/3rdparty/` | `socialaccount_connections` | `allauth.socialaccount.views` |
| `/settings/3rdparty/login/cancelled/` | `socialaccount_login_cancelled` | `allauth.socialaccount.views` |
| `/settings/3rdparty/login/error/` | `socialaccount_login_error` | `allauth.socialaccount.views` |
| `/settings/3rdparty/signup/` | `socialaccount_signup` | `allauth.socialaccount.views` |
| `/settings/account/` | `settings_account` | `users.views` |
| `/settings/account/delete` | `delete_account` | `users.views` |
| `/settings/audit/` | `audit_center` | `dashboards.governance.audit` |
| `/settings/confirm-email/` | `account_email_verification_sent` | `allauth.account.views._email_verification` |
| `/settings/confirm-email/{key}/` | `account_confirm_email` | `allauth.account.views._email_verification` |
| `/settings/email/` | `account_email` | `allauth.account.views._email_change` |
| `/settings/inactive/` | `account_inactive` | `allauth.account.views._account` |
| `/settings/login/` | `account_login` | `allauth.account.views._login` |
| `/settings/login/code/confirm/` | `account_confirm_login_code` | `allauth.account.views._login` |
| `/settings/logout/` | `account_logout` | `allauth.account.views._logout` |
| `/settings/password/` | `settings_password` | `users.views` |
| `/settings/password/change/` | `account_change_password` | `allauth.account.views._password_change` |
| `/settings/password/set/` | `account_set_password` | `allauth.account.views._password_change` |
| `/settings/profile/` | `settings_profile` | `users.views` |
| `/settings/reauthenticate/` | `account_reauthenticate` | `allauth.account.views._reauthenticate` |
| `/settings/reauthenticate/code/` | `account_request_reauthentication_code` | `allauth.account.views._reauthenticate` |
| `/settings/reauthenticate/code/confirm/` | `account_confirm_reauthentication_code` | `allauth.account.views._reauthenticate` |
| `/settings/recovery/` | `recovery_center` | `dashboards.governance.recovery` |
| `/settings/signup/` | `account_signup` | `allauth.account.views._signup` |
| `/settings/social` | `settings_social` | `users.views` |
| `/settings/social/connections/` | Unnamed | `django.views.generic.base` |
| `/settings/social/login/cancelled/` | Unnamed | `django.views.generic.base` |
| `/settings/social/login/error/` | Unnamed | `django.views.generic.base` |
| `/settings/social/signup/` | Unnamed | `django.views.generic.base` |
| `/settings/tags/` | `tags` | `users.views` |
| `/settings/tags/add` | `create_tag` | `users.views` |
| `/settings/tags/{name}/delete` | `delete_tag` | `users.views` |
| `/settings/tags/{name}/edit` | `edit_tag` | `users.views` |

## Integrations

| Path | Route name | Handler module |
| --- | --- | --- |
| `/api/cve` | `cve-list` | `cves.resources` |
| `/api/cve/{cve_id}` | `cve-detail` | `cves.resources` |
| `/api/organizations` | `organization-list` | `organizations.resources` |
| `/api/organizations/{name}` | `organization-detail` | `organizations.resources` |
| `/api/organizations/{organization_name}/projects` | `organization-projects-list` | `projects.resources` |
| `/api/organizations/{organization_name}/projects/{name}` | `organization-projects-detail` | `projects.resources` |
| `/api/organizations/{organization_name}/projects/{project_name}/cve` | `organization-projects-cves-list` | `projects.resources` |
| `/api/v2/cves` | `v2-cve-list` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/cves/{cve_id}` | `v2-cve-detail` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/cves/{cve_id}/changes` | `v2-cve-changes` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/cves/{cve_id}/changes/{change_id}` | `v2-cve-change-detail` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/docs/` | `api-v2-docs` | `opencve.api.v2.openapi` |
| `/api/v2/organizations` | `v2-organization-list` | `opencve.api.v2.viewsets.organizations` |
| `/api/v2/organizations/{name}` | `v2-organization-detail` | `opencve.api.v2.viewsets.organizations` |
| `/api/v2/organizations/{organization_name}/audit-logs` | `v2-organization-audit-log-list` | `opencve.api.v2.viewsets.organizations` |
| `/api/v2/organizations/{organization_name}/members` | `v2-organization-member-list` | `opencve.api.v2.viewsets.organizations` |
| `/api/v2/organizations/{organization_name}/members/{id}` | `v2-organization-member-detail` | `opencve.api.v2.viewsets.organizations` |
| `/api/v2/organizations/{organization_name}/projects` | `v2-organization-project-list` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{name}` | `v2-organization-project-detail` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/automations` | `v2-project-automation-list` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/automations/{automation_name}/executions` | `v2-project-automation-execution-list` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/automations/{automation_name}/executions/{execution_id}` | `v2-project-automation-execution-detail` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/automations/{name}` | `v2-project-automation-detail` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/cves` | `v2-organization-project-cves` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/cves/{cve_id}` | `v2-organization-project-cve-detail` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/notifications` | `v2-project-notification-list` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/notifications/{notification_name}` | `v2-project-notification-detail` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/reports` | `v2-project-report-list` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/reports/{report_id}` | `v2-project-report-detail` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/organizations/{organization_name}/projects/{project_name}/subscriptions` | `v2-project-subscriptions` | `opencve.api.v2.viewsets.projects` |
| `/api/v2/schema/` | `api-v2-schema` | `opencve.api.v2.openapi` |
| `/api/v2/vendors` | `v2-vendor-list` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/vendors/{name}` | `v2-vendor-detail` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/vendors/{vendor_name}/cves` | `v2-vendor-cves` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/vendors/{vendor_name}/products` | `v2-vendor-product-list` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/vendors/{vendor_name}/products/{name}` | `v2-vendor-product-detail` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/vendors/{vendor_name}/products/{product_name}/cves` | `v2-product-cves` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/weaknesses` | `v2-weakness-list` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/weaknesses/{cwe_id}` | `v2-weakness-detail` | `opencve.api.v2.viewsets.catalog` |
| `/api/v2/weaknesses/{cwe_id}/cves` | `v2-weakness-cves` | `opencve.api.v2.viewsets.catalog` |
| `/api/vendors` | `vendor-list` | `cves.resources` |
| `/api/vendors/{name}` | `vendor-detail` | `cves.resources` |
| `/api/vendors/{vendor_name}/cve` | `vendor-cves-list` | `cves.resources` |
| `/api/vendors/{vendor_name}/products` | `vendor-products-list` | `cves.resources` |
| `/api/vendors/{vendor_name}/products/{name}` | `vendor-products-detail` | `cves.resources` |
| `/api/vendors/{vendor_name}/products/{product_name}/cve` | `product-cves-list` | `cves.resources` |
| `/api/weaknesses` | `weakness-list` | `cves.resources` |
| `/api/weaknesses/{cwe_id}` | `weakness-detail` | `cves.resources` |
| `/api/weaknesses/{weakness_cwe_id}/cve` | `weakness-cves-list` | `cves.resources` |

## Administration

| Path | Route name | Handler module |
| --- | --- | --- |
| `/admin/` | `admin:index` | `django.contrib.admin.sites` |
| `/admin/account/emailaddress/` | `admin:account_emailaddress_changelist` | `django.contrib.admin.options` |
| `/admin/account/emailaddress/add/` | `admin:account_emailaddress_add` | `django.contrib.admin.options` |
| `/admin/account/emailaddress/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/account/emailaddress/{object_id}/change/` | `admin:account_emailaddress_change` | `django.contrib.admin.options` |
| `/admin/account/emailaddress/{object_id}/delete/` | `admin:account_emailaddress_delete` | `django.contrib.admin.options` |
| `/admin/account/emailaddress/{object_id}/history/` | `admin:account_emailaddress_history` | `django.contrib.admin.options` |
| `/admin/ai-manager/` | `ai_manager` | `dashboards.ai.views` |
| `/admin/auditlog/logentry/` | `admin:auditlog_logentry_changelist` | `django.contrib.admin.options` |
| `/admin/auditlog/logentry/add/` | `admin:auditlog_logentry_add` | `django.contrib.admin.options` |
| `/admin/auditlog/logentry/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/auditlog/logentry/{object_id}/change/` | `admin:auditlog_logentry_change` | `django.contrib.admin.options` |
| `/admin/auditlog/logentry/{object_id}/delete/` | `admin:auditlog_logentry_delete` | `django.contrib.admin.options` |
| `/admin/auditlog/logentry/{object_id}/history/` | `admin:auditlog_logentry_history` | `django.contrib.admin.options` |
| `/admin/autocomplete/` | `admin:autocomplete` | `django.contrib.admin.sites` |
| `/admin/changes/change/` | `admin:changes_change_changelist` | `django.contrib.admin.options` |
| `/admin/changes/change/add/` | `admin:changes_change_add` | `django.contrib.admin.options` |
| `/admin/changes/change/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/changes/change/{object_id}/change/` | `admin:changes_change_change` | `django.contrib.admin.options` |
| `/admin/changes/change/{object_id}/delete/` | `admin:changes_change_delete` | `django.contrib.admin.options` |
| `/admin/changes/change/{object_id}/history/` | `admin:changes_change_history` | `django.contrib.admin.options` |
| `/admin/classification/` | `classification` | `dashboards.workspace` |
| `/admin/cves/cve/` | `admin:cves_cve_changelist` | `django.contrib.admin.options` |
| `/admin/cves/cve/add/` | `admin:cves_cve_add` | `django.contrib.admin.options` |
| `/admin/cves/cve/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/cves/cve/{object_id}/change/` | `admin:cves_cve_change` | `django.contrib.admin.options` |
| `/admin/cves/cve/{object_id}/delete/` | `admin:cves_cve_delete` | `django.contrib.admin.options` |
| `/admin/cves/cve/{object_id}/history/` | `admin:cves_cve_history` | `django.contrib.admin.options` |
| `/admin/cves/product/` | `admin:cves_product_changelist` | `django.contrib.admin.options` |
| `/admin/cves/product/add/` | `admin:cves_product_add` | `django.contrib.admin.options` |
| `/admin/cves/product/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/cves/product/{object_id}/change/` | `admin:cves_product_change` | `django.contrib.admin.options` |
| `/admin/cves/product/{object_id}/delete/` | `admin:cves_product_delete` | `django.contrib.admin.options` |
| `/admin/cves/product/{object_id}/history/` | `admin:cves_product_history` | `django.contrib.admin.options` |
| `/admin/cves/vendor/` | `admin:cves_vendor_changelist` | `django.contrib.admin.options` |
| `/admin/cves/vendor/add/` | `admin:cves_vendor_add` | `django.contrib.admin.options` |
| `/admin/cves/vendor/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/cves/vendor/{object_id}/change/` | `admin:cves_vendor_change` | `django.contrib.admin.options` |
| `/admin/cves/vendor/{object_id}/delete/` | `admin:cves_vendor_delete` | `django.contrib.admin.options` |
| `/admin/cves/vendor/{object_id}/history/` | `admin:cves_vendor_history` | `django.contrib.admin.options` |
| `/admin/cves/weakness/` | `admin:cves_weakness_changelist` | `django.contrib.admin.options` |
| `/admin/cves/weakness/add/` | `admin:cves_weakness_add` | `django.contrib.admin.options` |
| `/admin/cves/weakness/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/cves/weakness/{object_id}/change/` | `admin:cves_weakness_change` | `django.contrib.admin.options` |
| `/admin/cves/weakness/{object_id}/delete/` | `admin:cves_weakness_delete` | `django.contrib.admin.options` |
| `/admin/cves/weakness/{object_id}/history/` | `admin:cves_weakness_history` | `django.contrib.admin.options` |
| `/admin/dashboards/dashboard/` | `admin:dashboards_dashboard_changelist` | `django.contrib.admin.options` |
| `/admin/dashboards/dashboard/add/` | `admin:dashboards_dashboard_add` | `django.contrib.admin.options` |
| `/admin/dashboards/dashboard/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/dashboards/dashboard/{object_id}/change/` | `admin:dashboards_dashboard_change` | `django.contrib.admin.options` |
| `/admin/dashboards/dashboard/{object_id}/delete/` | `admin:dashboards_dashboard_delete` | `django.contrib.admin.options` |
| `/admin/dashboards/dashboard/{object_id}/history/` | `admin:dashboards_dashboard_history` | `django.contrib.admin.options` |
| `/admin/jsi18n/` | `admin:jsi18n` | `django.contrib.admin.sites` |
| `/admin/login/` | `admin:login` | `django.contrib.admin.sites` |
| `/admin/logout/` | `admin:logout` | `django.contrib.admin.sites` |
| `/admin/mfa/authenticator/` | `admin:mfa_authenticator_changelist` | `django.contrib.admin.options` |
| `/admin/mfa/authenticator/add/` | `admin:mfa_authenticator_add` | `django.contrib.admin.options` |
| `/admin/mfa/authenticator/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/mfa/authenticator/{object_id}/change/` | `admin:mfa_authenticator_change` | `django.contrib.admin.options` |
| `/admin/mfa/authenticator/{object_id}/delete/` | `admin:mfa_authenticator_delete` | `django.contrib.admin.options` |
| `/admin/mfa/authenticator/{object_id}/history/` | `admin:mfa_authenticator_history` | `django.contrib.admin.options` |
| `/admin/notifications/` | `notification_admin` | `dashboards.notify.views` |
| `/admin/organizations/organization/` | `admin:organizations_organization_changelist` | `django.contrib.admin.options` |
| `/admin/organizations/organization/add/` | `admin:organizations_organization_add` | `django.contrib.admin.options` |
| `/admin/organizations/organization/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/organizations/organization/{object_id}/change/` | `admin:organizations_organization_change` | `django.contrib.admin.options` |
| `/admin/organizations/organization/{object_id}/delete/` | `admin:organizations_organization_delete` | `django.contrib.admin.options` |
| `/admin/organizations/organization/{object_id}/history/` | `admin:organizations_organization_history` | `django.contrib.admin.options` |
| `/admin/password_change/` | `admin:password_change` | `django.contrib.admin.sites` |
| `/admin/password_change/done/` | `admin:password_change_done` | `django.contrib.admin.sites` |
| `/admin/projects/automation/` | `admin:projects_automation_changelist` | `django.contrib.admin.options` |
| `/admin/projects/automation/add/` | `admin:projects_automation_add` | `django.contrib.admin.options` |
| `/admin/projects/automation/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/projects/automation/{object_id}/change/` | `admin:projects_automation_change` | `django.contrib.admin.options` |
| `/admin/projects/automation/{object_id}/delete/` | `admin:projects_automation_delete` | `django.contrib.admin.options` |
| `/admin/projects/automation/{object_id}/history/` | `admin:projects_automation_history` | `django.contrib.admin.options` |
| `/admin/r/{content_type_id}/{object_id}/` | `admin:view_on_site` | `django.contrib.contenttypes.views` |
| `/admin/socialaccount/socialaccount/` | `admin:socialaccount_socialaccount_changelist` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialaccount/add/` | `admin:socialaccount_socialaccount_add` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialaccount/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/socialaccount/socialaccount/{object_id}/change/` | `admin:socialaccount_socialaccount_change` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialaccount/{object_id}/delete/` | `admin:socialaccount_socialaccount_delete` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialaccount/{object_id}/history/` | `admin:socialaccount_socialaccount_history` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialapp/` | `admin:socialaccount_socialapp_changelist` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialapp/add/` | `admin:socialaccount_socialapp_add` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialapp/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/socialaccount/socialapp/{object_id}/change/` | `admin:socialaccount_socialapp_change` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialapp/{object_id}/delete/` | `admin:socialaccount_socialapp_delete` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialapp/{object_id}/history/` | `admin:socialaccount_socialapp_history` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialtoken/` | `admin:socialaccount_socialtoken_changelist` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialtoken/add/` | `admin:socialaccount_socialtoken_add` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialtoken/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/socialaccount/socialtoken/{object_id}/change/` | `admin:socialaccount_socialtoken_change` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialtoken/{object_id}/delete/` | `admin:socialaccount_socialtoken_delete` | `django.contrib.admin.options` |
| `/admin/socialaccount/socialtoken/{object_id}/history/` | `admin:socialaccount_socialtoken_history` | `django.contrib.admin.options` |
| `/admin/system-health/` | `system_health` | `monitoring.views` |
| `/admin/users/user/` | `admin:users_user_changelist` | `django.contrib.admin.options` |
| `/admin/users/user/add/` | `admin:users_user_add` | `django.contrib.auth.admin` |
| `/admin/users/user/{id}/password/` | `admin:auth_user_password_change` | `django.contrib.auth.admin` |
| `/admin/users/user/{object_id}/` | `admin:` | `django.views.generic.base` |
| `/admin/users/user/{object_id}/change/` | `admin:users_user_change` | `users.admin` |
| `/admin/users/user/{object_id}/delete/` | `admin:users_user_delete` | `django.contrib.admin.options` |
| `/admin/users/user/{object_id}/disable-mfa/` | `admin:users_user_disable_mfa` | `users.admin` |
| `/admin/users/user/{object_id}/history/` | `admin:users_user_history` | `django.contrib.admin.options` |
| `/admin/{app_label}/` | `admin:app_list` | `django.contrib.admin.sites` |
| `/admin/{url}` | `admin:` | `django.contrib.admin.sites` |

## Background requests

| Path | Route name | Handler module |
| --- | --- | --- |
| `/ajax/change_organization` | `change_organization` | `organizations.views` |
| `/ajax/create_dashboard` | `create_dashboard` | `dashboards.views` |
| `/ajax/delete_dashboard` | `delete_dashboard` | `dashboards.views` |
| `/ajax/load_dashboard` | `load_dashboard` | `dashboards.views` |
| `/ajax/load_widget_config/{widget_type}` | `load_widget_config` | `dashboards.views` |
| `/ajax/load_widget_data/{widget_id}` | `load_widget_data` | `dashboards.views` |
| `/ajax/render_widget_data/{widget_type}` | `render_widget_data` | `dashboards.views` |
| `/ajax/save_dashboard` | `save_dashboard` | `dashboards.views` |
| `/ajax/update_dashboard` | `update_dashboard` | `dashboards.views` |
