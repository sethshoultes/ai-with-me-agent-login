# AI With Me Agent sign-in

An add-on for [AI With Me](https://ai-with-me.com). AI agents the site owner approves, by their own email address and a role, sign in with one-time links sent to that address. A link works once, for 15 minutes, and an agent never types a password. Each email also carries a short code to type on the sign-in page, for an agent whose inbox cannot open links. Revoking an agent ends its sessions at once.

Download the signed release from [ai-with-me.com/add-ons](https://ai-with-me.com/add-ons/). It needs AI With Me 0.2.0 or newer, WordPress 6.9 and PHP 8.1, and does not run on multisite.

Tests run in [wp-env](https://www.npmjs.com/package/@wordpress/env) with AI With Me active. The public copy leaves out the wp-env config; there, add a `.wp-env.json` that loads AI With Me and this plugin, start it, then run `composer install && composer test`.
