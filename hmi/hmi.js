(function () {
  'use strict';

  var activeFilter = 'ALL';
  var currentData = null;

  var FALLBACK_DATA = {
    engine: 'ot-sentinel-ics/1.0.0',
    summary: {
      total_packets: 6, ics_frames: 6, modbus_frames: 4, s7comm_frames: 2,
      malformed_frames: 1, alert_count: 4
    },
    alerts: [
      {
        id: 'OT-0001', packet_index: 4, severity: 'CRITICAL', mitre_ics_id: 'T0855',
        rule_name: 'UNAUTHORIZED_ICS_WRITE', src_ip: '10.10.9.44', dst_ip: '10.10.1.10',
        protocol: 'MODBUS_TCP',
        detail: 'Unauthorized MODBUS_TCP write (Write Single Register, addr=40012, val=1000) from non-allowlisted source 10.10.9.44',
        raw_hex: '00 03 00 00 00 06 01 06 9C 4C 03 E8'
      },
      {
        id: 'OT-0002', packet_index: 4, severity: 'CRITICAL', mitre_ics_id: 'T0836',
        rule_name: 'SAFETY_REGISTER_MODIFICATION', src_ip: '10.10.9.44', dst_ip: '10.10.1.10',
        protocol: 'MODBUS_TCP',
        detail: 'Write targeted safety-critical holding register 40012 (value=1000) on PLC 10.10.1.10',
        raw_hex: '00 03 00 00 00 06 01 06 9C 4C 03 E8'
      },
      {
        id: 'OT-0003', packet_index: 5, severity: 'CRITICAL', mitre_ics_id: 'T0816',
        rule_name: 'S7COMM_PLC_STATE_CONTROL', src_ip: '10.10.9.44', dst_ip: '10.10.1.11',
        protocol: 'S7COMM',
        detail: 'Critical Siemens S7 PLC control/STOP command (PLC STOP Command) issued from 10.10.9.44 -> 10.10.1.11 [UNAUTHORIZED SOURCE]',
        raw_hex: '03 00 00 1D 02 F0 80 32 01 00 00 00 02 00 0C 00 00 29 00 00 00 00 00 09 50 5F 50 52 4F'
      },
      {
        id: 'OT-0004', packet_index: 6, severity: 'HIGH', mitre_ics_id: 'T0831',
        rule_name: 'ICS_PROTOCOL_MALFORMED_FRAME', src_ip: '10.10.9.44', dst_ip: '10.10.1.12',
        protocol: 'MODBUS_TCP',
        detail: 'MODBUS_TCP framing anomaly: Invalid MBAP Protocol ID',
        raw_hex: '00 04 13 37 00 06 01 06 00 01 00 FF'
      }
    ],
    events: [
      { packet_index: 1, protocol: 'MODBUS_TCP', src_ip: '10.10.2.5', dst_ip: '10.10.1.10', function_name: 'Read Holding Registers', target_address: 40001, quantity_or_value: 8, is_write_or_control: false, raw_hex: '00 01 00 00 00 06 01 03 9C 41 00 08' },
      { packet_index: 2, protocol: 'S7COMM', src_ip: '10.10.2.5', dst_ip: '10.10.1.11', function_name: 'Setup Communication', target_address: 0, quantity_or_value: 0, is_write_or_control: false, raw_hex: '03 00 00 19 02 F0 80 32 01 00 00 00 01 00 08 00 00 F0 00 00 01 00 01 01 E0' },
      { packet_index: 3, protocol: 'MODBUS_TCP', src_ip: '10.10.2.5', dst_ip: '10.10.1.12', function_name: 'Read Coils', target_address: 0, quantity_or_value: 16, is_write_or_control: false, raw_hex: '00 02 00 00 00 06 01 01 00 00 00 10' },
      { packet_index: 4, protocol: 'MODBUS_TCP', src_ip: '10.10.9.44', dst_ip: '10.10.1.10', function_name: 'Write Single Register', target_address: 40012, quantity_or_value: 1000, is_write_or_control: true, raw_hex: '00 03 00 00 00 06 01 06 9C 4C 03 E8' },
      { packet_index: 5, protocol: 'S7COMM', src_ip: '10.10.9.44', dst_ip: '10.10.1.11', function_name: 'PLC STOP Command', target_address: 0, quantity_or_value: 0, is_write_or_control: true, raw_hex: '03 00 00 1D 02 F0 80 32 01 00 00 00 02 00 0C 00 00 29 00 00 00 00 00 09 50 5F 50 52 4F' },
      { packet_index: 6, protocol: 'MODBUS_TCP', src_ip: '10.10.9.44', dst_ip: '10.10.1.12', function_name: 'Invalid MBAP Protocol ID', target_address: 0, quantity_or_value: 0, is_write_or_control: false, raw_hex: '00 04 13 37 00 06 01 06 00 01 00 FF' }
    ]
  };

  function showHex(label, hex) {
    document.getElementById('hex-inspector').textContent = label + '\n' + hex;
  }

  function render(data) {
    currentData = data;
    var s = data.summary || {};
    document.getElementById('kpi-total').textContent = s.total_packets ?? 0;
    document.getElementById('kpi-modbus').textContent = s.modbus_frames ?? 0;
    document.getElementById('kpi-s7').textContent = s.s7comm_frames ?? 0;
    document.getElementById('kpi-malformed').textContent = s.malformed_frames ?? 0;
    document.getElementById('kpi-alerts').textContent = s.alert_count ?? 0;

    var statePill = document.getElementById('system-state');
    if ((s.alert_count || 0) > 0) {
      statePill.textContent = 'ALARM ACTIVE (' + s.alert_count + ')';
      statePill.classList.add('alarm');
    } else {
      statePill.textContent = 'NOMINAL';
      statePill.classList.remove('alarm');
    }

    var tbody = document.getElementById('events-tbody');
    tbody.innerHTML = '';
    (data.events || []).forEach(function (ev) {
      var tr = document.createElement('tr');
      var cls = ev.is_write_or_control ? 'tag-write' : 'tag-read';
      tr.innerHTML =
        '<td>#' + ev.packet_index + '</td>' +
        '<td>' + ev.protocol + '</td>' +
        '<td>' + ev.src_ip + ' → ' + ev.dst_ip + '</td>' +
        '<td class="' + cls + '">' + ev.function_name + '</td>' +
        '<td>' + (ev.target_address || '-') + ' / ' + (ev.quantity_or_value || '-') + '</td>';
      tr.addEventListener('click', function () {
        showHex('PKT #' + ev.packet_index + ' [' + ev.protocol + '] ' + ev.src_ip + ' -> ' + ev.dst_ip, ev.raw_hex);
      });
      tbody.appendChild(tr);
    });

    var list = document.getElementById('alerts-list');
    list.innerHTML = '';
    var alerts = (data.alerts || []).filter(function (a) {
      return activeFilter === 'ALL' || a.severity === activeFilter;
    });
    alerts.forEach(function (a) {
      var card = document.createElement('div');
      card.className = 'alert-card ' + a.severity;
      card.innerHTML =
        '<div class="alert-top">' +
          '<span class="sev-badge">' + a.severity + ' · ' + a.id + '</span>' +
          '<span class="mitre-tag">MITRE ICS ' + a.mitre_ics_id + ' · PKT #' + a.packet_index + '</span>' +
        '</div>' +
        '<div class="alert-rule">' + a.rule_name + '</div>' +
        '<div class="alert-detail">' + a.detail + '</div>';
      card.addEventListener('click', function () {
        showHex(a.id + ' [' + a.mitre_ics_id + '] ' + a.src_ip + ' -> ' + a.dst_ip, a.raw_hex);
      });
      list.appendChild(card);
    });

    if (alerts.length > 0) {
      showHex(alerts[0].id + ' [' + alerts[0].mitre_ics_id + '] ' + alerts[0].src_ip + ' -> ' + alerts[0].dst_ip, alerts[0].raw_hex);
    }
  }

  document.querySelectorAll('.sev-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      activeFilter = btn.getAttribute('data-sev');
      document.querySelectorAll('.sev-btn').forEach(function (b) { b.classList.toggle('active', b === btn); });
      if (currentData) render(currentData);
    });
  });

  document.getElementById('json-upload').addEventListener('change', function (e) {
    var file = e.target.files[0];
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      try { render(JSON.parse(reader.result)); } catch (err) { alert('Invalid ot-sentinel JSON file.'); }
    };
    reader.readAsText(file);
  });

  fetch('sample-telemetry.json')
    .then(function (r) { return r.ok ? r.json() : FALLBACK_DATA; })
    .then(render)
    .catch(function () { render(FALLBACK_DATA); });
})();
