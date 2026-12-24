# TRACKIFY Final 2.0

## Preserved
- Original Phase 8 logistics dashboard structure, cards, tables, light/dark themes, and vehicle hero images.
- Existing shipment, tracking, booking, warehouse, fleet, operations, notifications, FastAPI, SQLite, Zero Trust and Isolation Forest functionality.

## Dashboard refinements
- Admin display name is **Moon**.
- Hero vehicle image is slightly zoomed out while still filling the banner.
- Recent consignments uses the full dashboard width.
- Responsive layout scales cleanly on smaller windows.
- Settings contains only basic appearance, alert, compact-layout and API documentation options.

## Zero Trust navigation
- Collapsed by default.
- Contains Control Plane, AI Threat Detection, Incident Detection and Response, and Security Operations Center.
- A blinking red dot appears beside Zero Trust for unseen incidents.

## SOC
- Four compact cards: Zero Trust Stream, AI Prediction, Incident Timeline, and MITRE ATT&CK & Response.
- Cards reveal data only after an incident exists.
- Clicking one card opens a single full-width investigation workspace.
- Zero Trust view explains authorization failures.
- AI view shows Isolation Forest risk graph and prediction details.
- Timeline view fills the workspace.
- MITRE view shows the current incident, attack chain, tactics, techniques, impact and remediation.

## Automated incident response
- Read-only; no manual simulation or response buttons.
- Shows response given, quarantined identities, revoked tokens and incident history.

## Attack Simulation
- Separate app on port 8081.
- Uses the uploaded looping video background with a subtle purple overlay.
- Includes Lateral Movement, Insider Data Export and GPS Spoofing forms.
- The removed explanatory sentence is not shown.

## Machine learning
- Runtime uses Isolation Forest `predict()` and `decision_function()`.
- GPS and insider events use anomaly inference.
- Lateral movement is enforced by the Zero Trust policy engine.

## Final 2.1 visual refinements
- Enlarged the dashboard hero frame and switched the vehicle artwork to `object-fit: contain` so the full bus/truck is visible.
- Replaced SOC incident-timeline flag shapes and connecting line with compact color-coded circular stage markers.
- Upgraded the AI Prediction visualization with labeled 0–100 risk bands, a high-risk threshold, latest-event marker, axis descriptions, and an explanation of what the graph means.
- Improved light-mode graph visibility by using a burgundy chart line and fill; dark mode keeps the mustard chart accent.
