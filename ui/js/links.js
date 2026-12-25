/* « Envoyer vers… » : une adresse IP, un nom de domaine ou une adresse MAC repérés dans un résultat
   peuvent être transmis à un autre outil, qui s'ouvre avec le champ déjà rempli (rien n'est lancé tout seul). */
(function () {
  'use strict';

  const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const MAC = /^[0-9a-f]{2}([:-])[0-9a-f]{2}(\1[0-9a-f]{2}){4}$/i;
  const DOMAIN = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;

  /** Nature d'une valeur : 'ip', 'mac', 'host' ou null. La cellule doit être exactement cette valeur. */
  function kindOf(text) {
    const value = String(text).trim();
    const ip = IPV4.exec(value);
    if (ip && ip.slice(1).every((n) => Number(n) <= 255) && value !== '0.0.0.0') return 'ip';
    if (MAC.test(value)) return 'mac';
    if (DOMAIN.test(value)) return 'host';
    return null;
  }

  // Outil -> champ à remplir et façon de présenter la valeur. Les outils absents de la liste sont ignorés.
  const NETWORK = [
    { tool: 'port_scanner', field: 'host', label: 'Scanner de ports' },
    { tool: 'ping_monitor', field: 'targets', label: 'Ping continu' },
    { tool: 'traceroute', field: 'host', label: 'Traceroute' },
    { tool: 'whois_rdap', field: 'query', label: 'Whois / RDAP' },
    { tool: 'ip_geolocation', field: 'ip', label: 'Géolocalisation IP' },
    { tool: 'tls_cert', field: 'host', label: 'Certificat TLS' },
    { tool: 'http_headers', field: 'url', label: 'En-têtes HTTP', format: (v) => `https://${v}/` },
    { tool: 'dns_lookup', field: 'name', label: 'Requêtes DNS' },
    { tool: 'snmp_client', field: 'host', label: 'Client SNMP' },
  ];
  // Un nom de domaine peut aussi être celui d'une messagerie à contrôler (l'outil cherche alors ses serveurs MX).
  const DOMAIN_ONLY = [{ tool: 'mail_tester', field: 'domain', label: 'Testeur de messagerie' }];
  const TARGETS = {
    ip: NETWORK,
    host: NETWORK.concat(DOMAIN_ONLY),
    mac: [
      { tool: 'mac_vendor', field: 'macs', label: 'Fabricant d’une adresse MAC' },
      { tool: 'wake_on_lan', field: 'mac', label: 'Wake-on-LAN' },
    ],
  };

  /** Outils proposés pour une valeur, sauf l'outil actuellement ouvert. */
  function targetsFor(text, available, currentId) {
    const kind = kindOf(text);
    if (!kind) return [];
    const value = String(text).trim();
    const known = new Set(available.map((u) => u.id));
    const names = new Map(available.map((u) => [u.id, u.name]));
    return TARGETS[kind]
      .filter((t) => known.has(t.tool) && t.tool !== currentId)
      .map((t) => ({ tool: t.tool, field: t.field, label: names.get(t.tool) || t.label, value: t.format ? t.format(value) : value }));
  }

  window.MultitoolLinks = { kindOf, targetsFor };
})();
