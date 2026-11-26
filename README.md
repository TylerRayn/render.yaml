

services:
  - type: web
    name: tylerraynfans
    runtime: node
    plan: starter
    region: ohio
    buildCommand: npm install
    startCommand: npm start
    healthCheckPath: /healthz
    envVars:
      - key: NODE_ENV
        value: production
      - key: SESSION_SECRET
        generateValue: true
      - key: DATABASE_FILE
        value: /var/data/tylerraynfans.sqlite
      - key: TRUST_PROXY
        value: "1"
    disk:
      name: tylerraynfans-data
      mountPath: /var/data
      sizeGB: 1
