// Hand-written OpenAPI 3.0 spec, served at /api/openapi.json and rendered by
// /api/docs (Swagger UI loaded from a CDN — no swagger-ui-express/swagger-jsdoc
// dependency needed for one static spec + one static HTML page).
const bearer = [{ bearerAuth: [] }];
const err = (desc) => ({ description: desc, content: { "application/json": { schema: { type: "object", properties: { error: { type: "string" } } } } } });

export const openapiSpec = {
  openapi: "3.0.3",
  info: {
    title: "Flowdesk CRM API",
    version: "1.0.0",
    description: "REST API for the Flowdesk CRM backend (Express + MySQL). All /api/* routes except auth/login, the lead intake webhook, and the Google OAuth redirect require `Authorization: Bearer <jwt>` from /api/auth/login.",
  },
  servers: [{ url: "http://localhost:4000" }],
  components: {
    securitySchemes: { bearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" } },
    schemas: {
      Deal: {
        type: "object",
        properties: {
          id: { type: "string" }, company: { type: "string" }, contact: { type: "string", nullable: true },
          email: { type: "string", nullable: true }, value: { type: "number" },
          stage: { type: "string", enum: ["new", "qualified", "proposal", "negotiation", "won"] },
          owner: { type: "string" }, tag: { type: "string", nullable: true }, activity: { type: "string" },
          date: { type: "string" }, customValues: { type: "object", additionalProperties: true },
        },
      },
      Lead: {
        type: "object",
        properties: {
          id: { type: "string" }, name: { type: "string" }, title: { type: "string", nullable: true },
          company: { type: "string" }, country: { type: "string", nullable: true },
          source: { type: "string", enum: ["website", "email", "api"] }, score: { type: "integer" },
          breakdown: { type: "string", nullable: true }, owner: { type: "string", nullable: true },
          rule: { type: "string", nullable: true }, customValues: { type: "object", additionalProperties: true },
        },
      },
      CalendarEvent: {
        type: "object",
        properties: { id: { type: "string" }, title: { type: "string" }, starts_at: { type: "string" }, ends_at: { type: "string" } },
      },
    },
  },
  security: bearer,
  tags: [
    { name: "Auth" }, { name: "Leads" }, { name: "Google Calendar" }, { name: "Owners" },
    { name: "Deals" }, { name: "Studio — Custom Fields" }, { name: "Studio — Automations" },
    { name: "Dashboard" }, { name: "Calendar" }, { name: "Billing" },
  ],
  paths: {
    "/health": {
      get: { tags: ["Auth"], summary: "Liveness check — confirms the DB pool can connect", security: [], responses: { 200: { description: "ok" } } },
    },
    "/api/auth/login": {
      post: {
        tags: ["Auth"], summary: "Log in", security: [],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["email", "password"], properties: { email: { type: "string" }, password: { type: "string" } } } } } },
        responses: { 200: { description: "JWT + user profile" }, 401: err("invalid_credentials") },
      },
    },
    "/api/auth/signup": {
      post: {
        tags: ["Auth"], summary: "Step 1/2 — stage a signup and email a verification OTP", security: [],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["name", "email", "password"], properties: { name: { type: "string" }, email: { type: "string" }, password: { type: "string", minLength: 8 } } } } } },
        responses: { 200: { description: "OTP sent" }, 400: err("validation_error"), 409: err("email_taken") },
      },
    },
    "/api/auth/signup/verify-otp": {
      post: {
        tags: ["Auth"], summary: "Step 2/2 — verify the OTP, create the account (role defaults to sales), and log in", security: [],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["email", "otp"], properties: { email: { type: "string" }, otp: { type: "string" } } } } } },
        responses: { 201: { description: "JWT + user profile" }, 400: err("invalid_or_expired_otp"), 409: err("email_taken") },
      },
    },
    "/api/auth/forgot-password": {
      post: {
        tags: ["Auth"], summary: "Request a password-reset OTP by email", security: [],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["email"], properties: { email: { type: "string" } } } } } },
        responses: { 200: { description: "OTP sent" }, 404: err("email_not_registered") },
      },
    },
    "/api/auth/verify-otp": {
      post: {
        tags: ["Auth"], summary: "Verify the 6-digit OTP, get a short-lived reset token", security: [],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["email", "otp"], properties: { email: { type: "string" }, otp: { type: "string" } } } } } },
        responses: { 200: { description: "{ resetToken }" }, 400: err("invalid_or_expired_otp") },
      },
    },
    "/api/auth/reset-password": {
      post: {
        tags: ["Auth"], summary: "Set a new password using a verified reset token", security: [],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["resetToken", "password"], properties: { resetToken: { type: "string" }, password: { type: "string", minLength: 8 } } } } } },
        responses: { 200: { description: "Password updated" }, 401: err("invalid_or_expired_reset_token") },
      },
    },
    "/api/auth/me": {
      get: { tags: ["Auth"], summary: "Current user from the JWT", security: bearer, responses: { 200: { description: "user" } } },
    },
    "/api/leads/intake": {
      post: {
        tags: ["Leads"], summary: "Public lead capture webhook (website form / email parser / external API) — no auth", security: [],
        requestBody: {
          required: true,
          content: { "application/json": { schema: { type: "object", required: ["name", "company"], properties: {
            name: { type: "string" }, company: { type: "string" }, email: { type: "string" }, country: { type: "string" },
            source: { type: "string", enum: ["website", "email", "api"], default: "api" }, score: { type: "integer", minimum: 0, maximum: 100, default: 50 },
          } } } },
        },
        responses: { 201: { description: "created lead id" }, 400: err("name and company are required") },
      },
    },
    "/api/google/connect": {
      get: {
        tags: ["Google Calendar"], summary: "Browser redirect into Google's OAuth consent screen", security: [],
        parameters: [{ name: "token", in: "query", required: true, schema: { type: "string" }, description: "The user's JWT — can't ride an Authorization header since this is a top-level navigation, not a fetch." }],
        responses: { 302: { description: "redirect to accounts.google.com" }, 401: { description: "invalid/expired token" } },
      },
    },
    "/api/google/callback": {
      get: {
        tags: ["Google Calendar"], summary: "OAuth callback — exchanges the auth code for tokens and stores them on the user", security: [],
        parameters: [{ name: "code", in: "query", schema: { type: "string" } }, { name: "state", in: "query", schema: { type: "string" } }],
        responses: { 302: { description: "redirect back to the Calendar screen" }, 400: { description: "invalid/expired state" } },
      },
    },
    "/api/google/status": {
      get: { tags: ["Google Calendar"], summary: "Whether the current user has a connected Google Calendar", security: bearer, responses: { 200: { description: "{ connected: boolean }" } } },
    },
    "/api/google/sync": {
      post: { tags: ["Google Calendar"], summary: "Pull events from the user's Google Calendar (next 30 days) into Flowdesk", security: bearer, responses: { 200: { description: "{ imported: number }" }, 400: err("google_not_connected") } },
    },
    "/api/owners": {
      get: { tags: ["Owners"], summary: "List users (id/name/initials) for owner pickers", security: bearer, responses: { 200: { description: "array of owners" } } },
    },
    "/api/deals": {
      get: { tags: ["Deals"], summary: "List deals (a Rep only sees their own)", security: bearer, responses: { 200: { description: "array of Deal", content: { "application/json": { schema: { type: "array", items: { $ref: "#/components/schemas/Deal" } } } } } } },
      post: {
        tags: ["Deals"], summary: "Create a deal", security: bearer,
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["company", "owner"], properties: {
          company: { type: "string" }, contact: { type: "string" }, email: { type: "string" }, value: { type: "number" },
          owner: { type: "string" }, tag: { type: "string" }, stage: { type: "string" }, customValues: { type: "object", additionalProperties: true },
        } } } } },
        responses: { 200: { description: "created Deal" }, 400: err("company and owner are required") },
      },
    },
    "/api/deals/{id}": {
      patch: {
        tags: ["Deals"], summary: "Update a deal (partial)", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: { content: { "application/json": { schema: { type: "object", properties: {
          stage: { type: "string" }, activity: { type: "string" }, company: { type: "string" }, contact: { type: "string" },
          email: { type: "string" }, value: { type: "number" }, tag: { type: "string" }, owner: { type: "string" }, customValues: { type: "object", additionalProperties: true },
        } } } } },
        responses: { 200: { description: "updated Deal" }, 400: err("nothing to update"), 403: err("forbidden_row — Rep doesn't own this deal"), 404: err("deal not found") },
      },
      delete: {
        tags: ["Deals"], summary: "Delete a deal (admin/lead sales only)", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { 204: { description: "deleted" }, 409: err("still referenced by a converted lead or calendar event") },
      },
    },
    "/api/deal-notes": {
      get: { tags: ["Deals"], summary: "All chatter notes, grouped by deal_id", security: bearer, responses: { 200: { description: "{ [dealId]: Note[] }" } } },
    },
    "/api/deals/{id}/notes": {
      post: {
        tags: ["Deals"], summary: "Log a chatter note on a deal", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["icon", "text"], properties: { icon: { type: "string" }, text: { type: "string" } } } } } },
        responses: { 200: { description: "created note" } },
      },
    },
    "/api/leads": {
      get: { tags: ["Leads"], summary: "List open leads (status='new'; a Rep only sees their own)", security: bearer, responses: { 200: { description: "array of Lead", content: { "application/json": { schema: { type: "array", items: { $ref: "#/components/schemas/Lead" } } } } } } },
    },
    "/api/leads/{id}/convert": {
      post: {
        tags: ["Leads"], summary: "Convert a lead into a deal", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { 200: { description: "created Deal" }, 403: err("forbidden_row"), 404: err("lead not found") },
      },
    },
    "/api/leads/{id}/disqualify": {
      post: {
        tags: ["Leads"], summary: "Disqualify a lead (soft delete — drops out of the open-leads list)", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { 204: { description: "disqualified" }, 403: err("forbidden_row") },
      },
    },
    "/api/custom-fields": {
      get: { tags: ["Studio — Custom Fields"], summary: "List custom field definitions", security: bearer, responses: { 200: { description: "array of field defs" } } },
      post: {
        tags: ["Studio — Custom Fields"], summary: "Create a custom field (admin/lead sales only)", security: bearer,
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["label", "type"], properties: { label: { type: "string" }, type: { type: "string", enum: ["Text", "Number", "Date", "Selection", "Checkbox", "Currency", "Phone"] } } } } } },
        responses: { 200: { description: "created field def" } },
      },
    },
    "/api/custom-fields/{id}": {
      delete: {
        tags: ["Studio — Custom Fields"], summary: "Delete a custom field definition (admin/lead sales only)", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { 204: { description: "deleted" } },
      },
    },
    "/api/custom-field-values": {
      post: {
        tags: ["Studio — Custom Fields"], summary: "Set custom field value(s) on a lead or deal record",
        security: bearer,
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["entity", "record_id", "values"], properties: {
          entity: { type: "string", enum: ["lead", "deal"] }, record_id: { type: "string" },
          values: { type: "object", additionalProperties: true, description: "{ [field_id]: value }" },
        } } } } },
        responses: { 204: { description: "saved" }, 400: err("entity, record_id and values are required") },
      },
    },
    "/api/automation-rules": {
      get: { tags: ["Studio — Automations"], summary: "List automation rules", security: bearer, responses: { 200: { description: "array of rules" } } },
      post: {
        tags: ["Studio — Automations"], summary: "Create an automation rule (admin/lead sales only)", security: bearer,
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["field", "op", "value", "action", "icon"], properties: {
          field: { type: "string" }, op: { type: "string" }, value: { type: "string" }, action: { type: "string" }, icon: { type: "string" },
        } } } } },
        responses: { 200: { description: "created rule" } },
      },
    },
    "/api/automation-rules/{id}": {
      patch: {
        tags: ["Studio — Automations"], summary: "Enable/disable a rule (admin/lead sales only)", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        requestBody: { content: { "application/json": { schema: { type: "object", properties: { enabled: { type: "boolean" } } } } } },
        responses: { 204: { description: "updated" } },
      },
      delete: {
        tags: ["Studio — Automations"], summary: "Delete a rule (admin/lead sales only)", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { 204: { description: "deleted" } },
      },
    },
    "/api/activities": {
      get: {
        tags: ["Dashboard"], summary: "Next N upcoming activities across all deals", security: bearer,
        parameters: [{ name: "limit", in: "query", schema: { type: "integer", default: 5, minimum: 1, maximum: 50 } }],
        responses: { 200: { description: "array of activities" } },
      },
    },
    "/api/calendar-events": {
      get: { tags: ["Calendar"], summary: "List all calendar events", security: bearer, responses: { 200: { description: "array of CalendarEvent", content: { "application/json": { schema: { type: "array", items: { $ref: "#/components/schemas/CalendarEvent" } } } } } } },
      post: {
        tags: ["Calendar"], summary: "Create an event (also pushed to Google Calendar if the user is connected)", security: bearer,
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["title", "starts_at", "ends_at"], properties: {
          title: { type: "string" }, starts_at: { type: "string", example: "2026-07-25 10:00:00" }, ends_at: { type: "string", example: "2026-07-25 11:00:00" },
        } } } } },
        responses: { 200: { description: "created CalendarEvent" }, 400: err("title, starts_at, ends_at are required") },
      },
    },
    "/api/calendar-events/{id}": {
      delete: {
        tags: ["Calendar"], summary: "Delete an event (also deleted from Google Calendar if it was synced)", security: bearer,
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        responses: { 204: { description: "deleted" } },
      },
    },
    "/api/plans": {
      get: {
        tags: ["Billing"], summary: "Public pricing — Plus/Pro/Custom, monthly + yearly, feature flags. Powers the landing page.", security: [],
        responses: { 200: { description: "array of { key, name, price_monthly_cents, price_yearly_cents, seat_limit, features }" } },
      },
    },
    "/api/org/plan": {
      get: {
        tags: ["Billing"], summary: "The current org's active subscription + which of the 7 nav screens its plan unlocks", security: bearer,
        responses: { 200: { description: "{ key, name, billing_cycle, status, features }" }, 404: err("no_subscription") },
      },
    },
  },
};
