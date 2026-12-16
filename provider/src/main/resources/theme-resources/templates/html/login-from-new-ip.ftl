<#import "template.ftl" as layout>
<@layout.emailLayout>
    ${kcSanitize(msg("loginFromNewIpBodyHtml", user.username, date, country, country_code, as_name, as_domain, browser, os, userAgent, ip))?no_esc}
</@layout.emailLayout>
