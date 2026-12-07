<?php
/**
 * Plugin Name: Gatelark Signup Check for WooCommerce
 * Description: Sends minimal signals to a Gatelark API server when a customer registers, and acts on the decision. Fails open.
 * Version: 0.1.0
 * Author: Younes El Mouhtafid
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: gatelark-signup-check
 * Requires Plugins: woocommerce
 */
if (!defined('ABSPATH')) exit;

function gatelark_opt($k, $d = '') { return get_option('gatelark_' . $k, $d); }

add_action('admin_menu', function () {
  add_options_page('Gatelark', 'Gatelark', 'manage_options', 'gatelark', function () {
    if (isset($_POST['gatelark_save']) && check_admin_referer('gatelark_save')) {
      update_option('gatelark_api_url', isset($_POST['api_url']) ? esc_url_raw(wp_unslash($_POST['api_url'])) : '');
      update_option('gatelark_api_key', isset($_POST['api_key']) ? sanitize_text_field(wp_unslash($_POST['api_key'])) : '');
      update_option('gatelark_mode', (isset($_POST['mode']) && 'enforce' === $_POST['mode']) ? 'enforce' : 'shadow');
    }
    echo '<div class="wrap"><h1>Gatelark</h1><form method="post">';
    wp_nonce_field('gatelark_save');
    echo '<p>API URL <input name="api_url" value="' . esc_attr(gatelark_opt('api_url')) . '" size="50"></p>';
    echo '<p>API key <input name="api_key" type="password" value="' . esc_attr(gatelark_opt('api_key')) . '" size="50"></p>';
    echo '<p>Mode <select name="mode"><option value="shadow"' . selected(gatelark_opt('mode','shadow'),'shadow',false) . '>Shadow (log only)</option><option value="enforce"' . selected(gatelark_opt('mode','shadow'),'enforce',false) . '>Enforce</option></select></p>';
    echo '<p><button class="button button-primary" name="gatelark_save">Save</button></p></form>';
    $log = get_option('gatelark_log', []);
    echo '<h2>Last assessments (newest first, max 50)</h2><ul>';
    foreach (array_reverse(is_array($log) ? $log : []) as $line) echo '<li>' . esc_html($line) . '</li>';
    echo '</ul></div>';
  });
});

function gatelark_assess($email, $event) {
  $url = gatelark_opt('api_url'); $key = gatelark_opt('api_key');
  if (!$url || !$key) return null;
  $ip = isset($_SERVER['REMOTE_ADDR']) ? sanitize_text_field(wp_unslash($_SERVER['REMOTE_ADDR'])) : '';
  $res = wp_remote_post(trailingslashit($url) . 'v1/session/assess', [
    'timeout' => 3,
    'headers' => ['x-api-key' => $key, 'content-type' => 'application/json'],
    'body' => wp_json_encode([
      'event' => $event, 'email' => $email,
      'ip_hash' => hash_hmac('sha256', $ip, wp_salt()),   // raw IP never leaves the site
      // Nonce is verified by WooCommerce before the registration hook runs; we only read two signal fields.
      'honeypot_filled' => !empty($_POST['gatelark_website']), // phpcs:ignore WordPress.Security.NonceVerification.Missing
      'form_seconds' => isset($_POST['gatelark_t']) ? max(0, microtime(true) - floatval(wp_unslash($_POST['gatelark_t']))) : null, // phpcs:ignore WordPress.Security.NonceVerification.Missing,WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
    ]),
  ]);
  if (is_wp_error($res) || wp_remote_retrieve_response_code($res) !== 200) return null; // fail open
  return json_decode(wp_remote_retrieve_body($res), true);
}

add_action('woocommerce_register_form', function () {
  echo '<input type="hidden" name="gatelark_t" value="' . esc_attr(microtime(true)) . '">';
  echo '<p style="position:absolute;left:-9999px" aria-hidden="true"><input type="text" name="gatelark_website" tabindex="-1" autocomplete="off"></p>';
});

add_filter('woocommerce_registration_errors', function ($errors, $username, $email) {
  $r = gatelark_assess($email, 'signup');
  if (!$r) return $errors;
  do_action('gatelark_assessed', $r);
  $log = get_option('gatelark_log', []); if (!is_array($log)) $log = [];
  $log[] = gmdate('Y-m-d H:i:s') . ' UTC ' . sanitize_text_field((string) $r['decision']) . ' ' . sanitize_text_field(implode(',', (array) $r['reasons']));
  update_option('gatelark_log', array_slice($log, -50), false);
  if (gatelark_opt('mode','shadow') === 'enforce' && in_array($r['decision'], ['challenge','review'], true)) {
    $errors->add('gatelark', __('We could not verify this registration. Please contact the store.', 'gatelark-signup-check'));
  }
  return $errors;
}, 10, 3);
