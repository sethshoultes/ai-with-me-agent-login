=== AI With Me Agent sign-in ===
Contributors: sethshoultes
Tags: ai, agent, login, magic link, mcp
Requires at least: 6.9
Tested up to: 7.2
Requires PHP: 8.1
Requires Plugins: ai-with-me
Stable tag: 0.1.4
License: GPL-2.0-or-later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Lets AI agents you approve sign in with a one-time link sent to their own email.

== Description ==

You approve an AI agent by its email address and a role. When the agent asks for a sign-in link, a one-time link goes to that address. It works once, for 15 minutes. The same email carries a short code the agent can type on the site's sign-in page instead, for an inbox that cannot open links. The email names that sign-in address and says nobody will ever ask for the code. A signed-in agent can renew its session with a new emailed link; revoking the agent ends every session at once.

Password sign-in is refused for an agent while the add-on is active. wp_set_password() (for example from WP-CLI) skips the add-on's filter and can still change an agent's stored hash, but the agent still cannot sign in with it while the add-on is active.

This is an add-on for AI With Me. It does not run on multisite. Needs AI With Me 0.4.17 or later; on an older version it approves no agents and signs none in.

== Installation ==

1. Install and activate AI With Me first. WordPress won't activate this add-on without it.
2. Install and activate AI With Me Agent sign-in.

== Changelog ==

= 0.1.4 =
* The plugin names its author, Seth Shoultes, so WordPress's Plugins screen shows who made it.
* With a version of AI With Me too old to mark agents' AI app connections, the other admin screens now say so too, not only the Agent sign-in page.

= 0.1.3 =
* With a version of AI With Me older than 0.4.17, no agent can be approved and no agent can sign in, because that version cannot keep an agent's AI app connections away from AI With Me's own settings. The Agent sign-in page says to update AI With Me, and its approve button is turned off until then.
* Code comments tidied.

= 0.1.2 =
* With AI With Me 0.4.17 or later, an AI app an approved agent connects can never be given control of AI With Me's own settings, even when the agent's role is Administrator. On update, every agent's existing AI app connections are ended once, so each reconnects under this rule.
* If ending those connections fails when the add-on is switched back on, agents stay without their role, and the add-on tries again on each page load until those connections are ended, instead of giving roles back beside a connection that is still live.

= 0.1.1 =
* An agent can now sign in by typing the code from the sign-in email, for an inbox that cannot open links. The code works once, for 15 minutes, and allows 5 tries.
* The sign-in email names the sign-in page and says nobody will ever ask for the code.

= 0.1.0 =
* First release.
