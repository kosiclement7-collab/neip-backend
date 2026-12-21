
import express from "express";
import cors from "cors";
import { createClient } from "@supabase/supabase-js";

const app = express();

app.use(cors());
app.use(express.json());

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_ANON_KEY;

if (!supabaseUrl || !supabaseKey) {
  throw new Error("Supabase environment variables are missing.");
}

const supabase = createClient(supabaseUrl, supabaseKey);

const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!serviceRoleKey) {
  throw new Error("Supabase service role key is missing.");
}

const adminSupabase = createClient(
  supabaseUrl,
  serviceRoleKey,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false
    }
  }
);

async function requireAdmin(req, res, next) {
  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : null;

  if (!token) {
    return res.status(401).json({
      error: "Authentication required."
    });
  }

  const { data: userData, error: userError } =
    await adminSupabase.auth.getUser(token);

  if (userError || !userData.user) {
    return res.status(401).json({
      error: "Invalid or expired session."
    });
  }

  const { data: roleData, error: roleError } = await adminSupabase
    .from("user_roles")
    .select("role")
    .eq("user_id", userData.user.id)
    .maybeSingle();

  if (roleError || !roleData || roleData.role !== "admin") {
    return res.status(403).json({
      error: "Administrator access denied."
    });
  }

  req.adminUser = userData.user;
  next();
}

// Administrator login
app.post("/api/admin/login", async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res.status(400).json({
      error: "Email and password are required."
    });
  }

  const { data, error } = await supabase.auth.signInWithPassword({
    email,
    password
  });

  if (error || !data.user) {
    return res.status(401).json({
      error: "Invalid login credentials."
    });
  }

  const { data: roleData, error: roleError } = await supabase
    .from("user_roles")
    .select("role")
    .eq("user_id", data.user.id)
    .maybeSingle();

  if (roleError || !roleData || roleData.role !== "admin") {
    return res.status(403).json({
      error: "Administrator access denied."
    });
  }

  res.json({
    message: "Administrator login successful.",
    access_token: data.session.access_token,
    user: {
      id: data.user.id,
      email: data.user.email,
      role: roleData.role
    }
  });
});

// Verify administrator access
app.get("/api/admin/verify", async (req, res) => {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");

  if (!token) {
    return res.status(401).json({
      error: "Authentication required."
    });
  }

  const { data: userData, error: userError } =
    await supabase.auth.getUser(token);

  if (userError || !userData.user) {
    return res.status(401).json({
      error: "Invalid or expired session."
    });
  }

  const userClient = createClient(supabaseUrl, supabaseKey, {
    global: {
      headers: {
        Authorization: "Bearer " + token
      }
    }
  });

  const { data: roleData, error: roleError } = await userClient
    .from("user_roles")
    .select("role")
    .eq("user_id", userData.user.id)
    .maybeSingle();

  if (roleError || !roleData || roleData.role !== "admin") {
    return res.status(403).json({
      error: "Administrator access denied."
    });
  }

  res.json({
    authenticated: true,
    role: "admin",
    email: userData.user.email
  });
});


app.get("/", (req, res) => {
  res.json({
    name: "Nigeria Energy Intelligence Platform",
    status: "online",
    version: "1.0.0"
  });
});

app.get("/api/health", (req, res) => {
  res.json({ status: "ok", service: "NEIP API" });
});

app.get("/api/admin/check", requireAdmin, (req, res) => {
  res.json({
    authenticated: true,
    message: "Administrator permissions verified.",
    email: req.adminUser.email
  });
});

// Get all Nigerian states and FCT
app.get("/api/states", async (req, res) => {
  const { data, error } = await supabase
    .from("states")
    .select("*")
    .order("name");

  if (error) return res.status(500).json({ error: error.message });

  res.json({ count: data.length, data });
});

// Get energy indicators
app.get("/api/indicators", async (req, res) => {
  const { data, error } = await supabase
    .from("energy_indicators")
    .select("*, states(name, state_code)")
    .order("reporting_year", { ascending: false });

  if (error) return res.status(500).json({ error: error.message });

  res.json({ count: data.length, data });
});

// Get energy projects
app.get("/api/projects", async (req, res) => {
  const { data, error } = await supabase
    .from("energy_projects")
    .select("*, states(name, state_code)")
    .order("project_name");

  if (error) return res.status(500).json({ error: error.message });

  res.json({ count: data.length, data });
});

// Get dashboard summary
app.get("/api/summary", async (req, res) => {
  const { data, error } = await supabase
    .from("energy_indicators")
    .select(
      "electricity_access_pct_synthetic, grid_supply_reliability_pct_synthetic, clean_cooking_access_pct_synthetic"
    );

  if (error) return res.status(500).json({ error: error.message });

  const average = (field) => {
    const values = data
      .map(row => Number(row[field]))
      .filter(Number.isFinite);

    if (!values.length) return null;

    return Number(
      (values.reduce((sum, value) => sum + value, 0) / values.length)
        .toFixed(2)
    );
  };

  const { count: projectCount, error: projectError } =
    await supabase
      .from("energy_projects")
      .select("*", { count: "exact", head: true });

  if (projectError) {
    return res.status(500).json({ error: projectError.message });
  }

  res.json({
    statesCovered: data.length,
    totalProjects: projectCount,
    averageElectricityAccess:
      average("electricity_access_pct_synthetic"),
    averageGridReliability:
      average("grid_supply_reliability_pct_synthetic"),
    averageCleanCookingAccess:
      average("clean_cooking_access_pct_synthetic"),
    dataNotice: "Synthetic demonstration data, not official statistics."
  });
});

// Handle unknown endpoints
app.use((req, res) => {
  res.status(404).json({ error: "Endpoint not found" });
});

// Handle server errors
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

export default app;
