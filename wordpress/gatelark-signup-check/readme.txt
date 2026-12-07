=== Gatelark Signup Check for WooCommerce ===
Contributors: younesmouhtafid
Tags: woocommerce, spam, registration, fake accounts, bot protection
Requires at least: 6.0
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.1.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Flags suspicious WooCommerce registrations using a Gatelark API server that you run yourself. Early version.

== Description ==

Gatelark Signup Check for WooCommerce checks new customer registrations and asks a Gatelark API server for a risk level with plain reasons (for example: hidden field filled, form submitted too fast, disposable email domain, many attempts from one network).

* Shadow mode (default): only records what it would have flagged (last 50 entries, shown on the settings page). Nothing changes for your customers.
* Enforce mode: rejects registrations that the server marks "challenge" or "review".
* A single weak signal never causes a rejection on its own.
* If the API server cannot be reached, registrations go through normally (fails open).

**Early-stage notice.** This is version 0.1. It was tested only on synthetic scenarios and a local WordPress test. No accuracy or false-positive rate has been measured on real stores, and no results are promised. It does not replace your payment gateway's fraud tools. Use Shadow mode first and review what it flags.

**Requires your own server.** The plugin needs a running Gatelark API (open source, GPLv2 or later, Python/FastAPI, at https://github.com/salatrir-tech/gatelark and also in the separate "Gatelark API" download). There is no hosted service yet.

**Privacy.** The plugin sends the email address, a salted hash of the visitor IP (the raw IP is not sent), form timing, and whether the hidden field was filled, only to the API URL you configure. Nothing is sent to the plugin author. You are responsible for your own privacy notice and legal basis.

AI disclosure: parts of this software and its documentation were written with AI assistance and reviewed by the author.

== Installation ==

1. Run the Gatelark API server (source and README: https://github.com/salatrir-tech/gatelark) and create an API key.
2. Install and activate this plugin (WooCommerce required).
3. Go to Settings, Gatelark. Enter the API URL and key. Leave Mode on Shadow.
4. Review the "Last assessments" list on the same settings page before switching to Enforce.

== Frequently Asked Questions ==

= Does it block bots reliably? =
Unknown. It is an early rules-based version and has not been measured on real traffic.

= Can it block real customers? =
Yes, any filter can. That is why Shadow mode is the default and Enforce is optional.

== Changelog ==

= 0.1.0 =
* First early release.
