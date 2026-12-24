
import express from "express";
import { createHash } from "node:crypto";
import cors from "cors";
import multer from "multer";
import { parse } from "csv-parse/sync";
import { createClient } from "@supabase/supabase-js";
import { rateLimit } from "express-rate-limit";

const app = express();

app.use(cors({
  origin: "https://es-d-07068167520261226-01a2934f-157a-7247-b8f3-df7ac7730016.codepen.dev",
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization"]
}));
app.use(express.json());

const supabaseUrl = process.env.SUPABASE_URL;
const supabaseKey = process.env.SUPABASE_ANON_KEY;
const serviceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!supabaseUrl || !supabaseKey || !serviceRoleKey) {
  throw new Error("Supabase environment variables are missing.");
}

// Public/read-only Supabase client.
const supabase = createClient(
  supabaseUrl,
  supabaseKey,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
      detectSessionInUrl: false
    }
  }
);

// Server-side privileged Supabase client.
// Never expose this key to the frontend.
const adminSupabase = createClient(
  supabaseUrl,
  serviceRoleKey,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
      detectSessionInUrl: false
    }
  }
);

// CSV upload configuration.
const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: 5 * 1024 * 1024
  },
  fileFilter: (req, file, callback) => {
    if (!file.originalname.toLowerCase().endsWith(".csv")) {
      return callback(new Error("Only CSV files are allowed."));
    }

    callback(null, true);
  }
});

// Required CSV columns.
const indicatorColumns = [
  "state_id",
  "dataset_id",
  "reporting_year",
  "population_millions_synthetic",
  "electricity_access_pct_synthetic",
  "grid_supply_reliability_pct_synthetic",
  "clean_cooking_access_pct_synthetic",
  "mini_grid_sites_synthetic",
  "solar_public_facility_projects_synthetic",
  "illustrative_average_tariff_ngn_kwh",
  "data_status"
];

const numericColumns = [
  "reporting_year",
  "population_millions_synthetic",
  "electricity_access_pct_synthetic",
  "grid_supply_reliability_pct_synthetic",
  "clean_cooking_access_pct_synthetic",
  "mini_grid_sites_synthetic",
  "solar_public_facility_projects_synthetic",
  "illustrative_average_tariff_ngn_kwh"
];

const percentageColumns = [
  "electricity_access_pct_synthetic",
  "grid_supply_reliability_pct_synthetic",
  "clean_cooking_access_pct_synthetic"
];

const nonNegativeColumns = [
  "population_millions_synthetic",
  "mini_grid_sites_synthetic",
  "solar_public_facility_projects_synthetic",
  "illustrative_average_tariff_ngn_kwh"
];

const wholeNumberColumns = [
  "reporting_year",
  "mini_grid_sites_synthetic",
  "solar_public_facility_projects_synthetic"
];

// Hash administrator access tokens before database storage.
function hashAdminToken(token) {
  return createHash("sha256")
    .update(token)
    .digest("hex");
}

// Protect administrator login against brute-force attempts.
const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: {
    error: "Too many login attempts. Please try again in 15 minutes."
  }
});

// Save dataset upload history.
async function saveUploadHistory({
  req,
  status,
  rowsReceived = 0,
  rowsProcessed = 0,
  errorMessage = null
}) {
  try {
    const { data, error } = await adminSupabase
      .from("dataset_upload_history")
      .insert({
        dataset_name: "Energy Indicators",
        source_name:
          req.body?.sourceName?.trim() || "Not provided",
        reporting_period:
          req.body?.reportingPeriod?.trim() || null,
        source_notes:
          req.body?.sourceNotes?.trim() || null,
        file_name: req.file?.originalname || "Unknown file",
        file_size_bytes: req.file?.size || 0,
        rows_received: rowsReceived,
        rows_processed: rowsProcessed,
        status,
        error_message: errorMessage,
        uploaded_by:
          req.adminUser?.email || "Unknown administrator",
        metadata: {
          upload_method: "CSV",
          conflict_resolution:
            "Upsert on state_id,reporting_year",
          data_notice: "Synthetic demonstration data"
        }
      })
      .select("id")
      .single();

    if (error) {
      console.error("Upload history database error:", error);
      return { error };
    }

    return { data, error: null };
  } catch (error) {
    console.error("Upload history exception:", error);
    return { error };
  }
}

// Administrator authorization middleware.
// Checks Supabase authentication, active session and admin role.
async function requireAdmin(req, res, next) {
  try {
    const authorization = req.headers.authorization || "";

    const token = authorization.startsWith("Bearer ")
      ? authorization.slice(7).trim()
      : null;

    if (!token) {
      return res.status(401).json({
        error: "Authentication required."
      });
    }

    // Verify the Supabase access token.
    const { data: userData, error: userError } =
      await adminSupabase.auth.getUser(token);

    if (userError || !userData.user) {
      return res.status(401).json({
        error: "Invalid or expired session."
      });
    }

    // Check the server-side session registry.
    const tokenHash = hashAdminToken(token);

    const { data: activeSession, error: sessionError } =
      await adminSupabase
        .from("admin_sessions")
        .select("id")
        .eq("token_hash", tokenHash)
        .eq("user_id", userData.user.id)
        .is("revoked_at", null)
        .gt("expires_at", new Date().toISOString())
        .maybeSingle();

    if (sessionError) {
      console.error("Admin session verification error:", sessionError);

      return res.status(500).json({
        error: "Could not verify administrator session."
      });
    }

    if (!activeSession) {
      return res.status(401).json({
        error: "Administrator session is expired or revoked."
      });
    }

    // Verify administrator role.
    const { data: roleData, error: roleError } =
      await adminSupabase
        .from("user_roles")
        .select("role")
        .eq("user_id", userData.user.id)
        .maybeSingle();

    if (roleError) {
      console.error("Admin role verification error:", roleError);

      return res.status(500).json({
        error: "Could not verify administrator permissions."
      });
    }

    if (!roleData || roleData.role !== "admin") {
      return res.status(403).json({
        error: "Administrator access denied."
      });
    }

    req.adminUser = userData.user;
    req.adminToken = token;
    req.adminSession = activeSession;

    return next();
  } catch (error) {
    console.error("Admin authorization error:", error);

    return res.status(500).json({
      error: "Administrator verification failed."
    });
  }
}

// Administrator login.
app.post(
  "/api/admin/login",
  adminLoginLimiter,
  async (req, res) => {
    try {
      const { email, password } = req.body || {};

      if (!email || !password) {
        return res.status(400).json({
          error: "Email and password are required."
        });
      }

      // Authenticate with Supabase.
      const { data, error } =
        await supabase.auth.signInWithPassword({
          email,
          password
        });

      if (error || !data.user || !data.session) {
        return res.status(401).json({
          error: "Invalid login credentials."
        });
      }

      // Check administrator role.
      const { data: roleData, error: roleError } =
        await adminSupabase
          .from("user_roles")
          .select("role")
          .eq("user_id", data.user.id)
          .maybeSingle();

      if (roleError) {
        console.error("Admin login role error:", roleError);

        return res.status(500).json({
          error: "Could not verify administrator permissions."
        });
      }

      if (!roleData || roleData.role !== "admin") {
        return res.status(403).json({
          error: "Administrator access denied."
        });
      }

      // Remove expired and previously revoked sessions.
      const { error: cleanupError } = await adminSupabase
        .from("admin_sessions")
        .delete()
        .or(
          `expires_at.lt.${new Date().toISOString()},revoked_at.not.is.null`
        );

      if (cleanupError) {
        console.error(
          "Administrator session cleanup warning:",
          cleanupError
        );
      }

      // Register the new administrator session.
      const tokenHash = hashAdminToken(
        data.session.access_token
      );

      const { error: sessionError } = await adminSupabase
        .from("admin_sessions")
        .insert({
          user_id: data.user.id,
          token_hash: tokenHash,
          expires_at: new Date(
            data.session.expires_at * 1000
          ).toISOString()
        });

      if (sessionError) {
        console.error(
          "Admin session registration error:",
          sessionError
        );

        return res.status(500).json({
          error: "Could not register administrator session. Please try again."
        });
      }

      return res.json({
        message: "Administrator login successful.",
        access_token: data.session.access_token,
        user: {
          id: data.user.id,
          email: data.user.email,
          role: roleData.role
        }
      });
    } catch (error) {
      console.error("Admin login error:", error);

      return res.status(500).json({
        error: "Administrator login failed."
      });
    }
  }
);

// Secure administrator logout.
// Revokes the server-side session.
app.post(
  "/api/admin/logout",
  requireAdmin,
  async (req, res) => {
    try {
      const { error } = await adminSupabase
        .from("admin_sessions")
        .update({
          revoked_at: new Date().toISOString()
        })
        .eq("id", req.adminSession.id)
        .eq("user_id", req.adminUser.id)
        .is("revoked_at", null);

      if (error) {
        console.error("Admin session revocation error:", error);

        return res.status(500).json({
          error: "Could not revoke administrator session."
        });
      }

      return res.json({
        success: true,
        message: "Administrator session revoked successfully."
      });
    } catch (error) {
      console.error("Admin logout exception:", error);

      return res.status(500).json({
        error: "Administrator logout failed."
      });
    }
  }
);

// Verify administrator access and active session.
app.get(
  "/api/admin/verify",
  requireAdmin,
  (req, res) => {
    res.json({
      authenticated: true,
      role: "admin",
      email: req.adminUser.email
    });
  }
);

// Verify administrator permissions.
app.get(
  "/api/admin/check",
  requireAdmin,
  (req, res) => {
    res.json({
      authenticated: true,
      message: "Administrator permissions verified.",
      email: req.adminUser.email
    });
  }
);

// Retrieve upload history.
app.get(
  "/api/admin/upload-history",
  requireAdmin,
  async (req, res) => {
    try {
      const limit = Math.min(
        Math.max(Number(req.query.limit) || 50, 1),
        200
      );

      const { data, error } = await adminSupabase
        .from("dataset_upload_history")
        .select("*")
        .order("uploaded_at", { ascending: false })
        .limit(limit);

      if (error) {
        console.error("Upload history retrieval error:", error);

        return res.status(500).json({
          error: "Could not retrieve upload history."
        });
      }

      return res.json({
        count: data.length,
        data
      });
    } catch (error) {
      console.error("Upload history error:", error);

      return res.status(500).json({
        error: "Unexpected error retrieving upload history."
      });
    }
  }
);

// CSV upload.
app.post(
  "/api/admin/upload",
  requireAdmin,
  upload.single("file"),
  async (req, res) => {
    let rowsReceived = 0;
    let historyRecorded = false;

    async function rejectUpload(message, statusCode = 400) {
      if (req.file && !historyRecorded) {
        const history = await saveUploadHistory({
          req,
          status: "failed",
          rowsReceived,
          rowsProcessed: 0,
          errorMessage: message
        });

        historyRecorded = !history.error;
      }

      return res.status(statusCode).json({
        error: message,
        historyRecorded
      });
    }

    try {
      if (!req.file) {
        return res.status(400).json({
          error: "Please select a CSV file."
        });
      }

      const sourceName = req.body.sourceName?.trim();
      const reportingPeriod =
        req.body.reportingPeriod?.trim();

      if (!sourceName) {
        return rejectUpload(
          "Please provide the dataset source name."
        );
      }

      if (!reportingPeriod) {
        return rejectUpload(
          "Please provide the dataset reporting period."
        );
      }

      let rows;

      try {
        rows = parse(req.file.buffer, {
          bom: true,
          skip_empty_lines: true,
          trim: true,
          relax_column_count: false
        });
      } catch (error) {
        return rejectUpload(
          "Could not read CSV file: " + error.message
        );
      }

      if (rows.length < 2) {
        return rejectUpload(
          "CSV must contain a header and at least one data row."
        );
      }

      const headers = rows[0].map(value =>
        String(value).trim()
      );

      if (new Set(headers).size !== headers.length) {
        return rejectUpload(
          "CSV contains duplicate column headings."
        );
      }

      const missingColumns = indicatorColumns.filter(
        column => !headers.includes(column)
      );

      const unexpectedColumns = headers.filter(
        column => !indicatorColumns.includes(column)
      );

      if (missingColumns.length || unexpectedColumns.length) {
        const message =
          "CSV column headings do not match the database. " +
          "Missing: " + missingColumns.join(", ") +
          ". Unexpected: " + unexpectedColumns.join(", ");

        return rejectUpload(message);
      }

      const columnIndexes = Object.fromEntries(
        headers.map((header, index) => [header, index])
      );

      const dataRows = rows.slice(1);
      rowsReceived = dataRows.length;

      if (dataRows.length > 5000) {
        return rejectUpload(
          "Maximum upload size is 5,000 data rows per file."
        );
      }

      const records = [];

      for (let i = 0; i < dataRows.length; i++) {
        const csvRow = dataRows[i];
        const lineNumber = i + 2;

        if (csvRow.length !== headers.length) {
          return rejectUpload(
            `CSV row ${lineNumber} has an incorrect number of fields.`
          );
        }

        const record = {};

        for (const column of indicatorColumns) {
          const rawValue = String(
            csvRow[columnIndexes[column]] ?? ""
          ).trim();

          if (
            [
              "state_id",
              "dataset_id",
              "reporting_year",
              "data_status"
            ].includes(column) &&
            !rawValue
          ) {
            return rejectUpload(
              `Row ${lineNumber}: ${column} is required.`
            );
          }

          if (
            column === "state_id" ||
            column === "dataset_id" ||
            column === "data_status"
          ) {
            record[column] = rawValue;
            continue;
          }

          if (numericColumns.includes(column)) {
            if (!rawValue) {
              record[column] = null;
              continue;
            }

            const number = Number(rawValue);

            if (!Number.isFinite(number)) {
              return rejectUpload(
                `Row ${lineNumber}: ${column} must be numeric.`
              );
            }

            if (
              percentageColumns.includes(column) &&
              (number < 0 || number > 100)
            ) {
              return rejectUpload(
                `Row ${lineNumber}: ${column} must be between 0 and 100.`
              );
            }

            if (
              nonNegativeColumns.includes(column) &&
              number < 0
            ) {
              return rejectUpload(
                `Row ${lineNumber}: ${column} cannot be negative.`
              );
            }

            if (
              wholeNumberColumns.includes(column) &&
              !Number.isInteger(number)
            ) {
              return rejectUpload(
                `Row ${lineNumber}: ${column} must be a whole number.`
              );
            }

            if (
              column === "reporting_year" &&
              (number < 2000 ||
                number > new Date().getFullYear())
            ) {
              return rejectUpload(
                `Row ${lineNumber}: reporting_year is outside the permitted range.`
              );
            }

            record[column] = number;
          }
        }

        records.push(record);
      }

      // Upsert: matching state/year records are updated.
      const { data, error } = await adminSupabase
        .from("energy_indicators")
        .upsert(records, {
          onConflict: "state_id,reporting_year"
        })
        .select("id");

      if (error) {
        console.error("CSV database upload error:", error);

        const history = await saveUploadHistory({
          req,
          status: "failed",
          rowsReceived,
          rowsProcessed: 0,
          errorMessage: error.message
        });

        historyRecorded = !history.error;

        return res.status(400).json({
          error: "Database upload failed: " + error.message,
          historyRecorded
        });
      }

      const rowsProcessed = data?.length || 0;

      const history = await saveUploadHistory({
        req,
        status: "success",
        rowsReceived,
        rowsProcessed
      });

      historyRecorded = !history.error;

      return res.status(201).json({
        success: true,
        message: "Energy indicators uploaded successfully.",
        uploadedRows: rowsProcessed,
        uploadedBy: req.adminUser.email,
        historySaved: historyRecorded,
        warning: historyRecorded
          ? null
          : "Data uploaded, but upload history could not be saved."
      });

    } catch (error) {
      console.error("CSV upload error:", error);

      if (req.file && !historyRecorded) {
        const history = await saveUploadHistory({
          req,
          status: "failed",
          rowsReceived,
          rowsProcessed: 0,
          errorMessage: error.message
        });

        historyRecorded = !history.error;
      }

      return res.status(500).json({
        error: "An unexpected error occurred during CSV upload.",
        historyRecorded
      });
    }
  }
);

// Get all Nigerian states and FCT.
app.get("/api/states", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("states")
      .select("*")
      .order("name");

    if (error) {
      return res.status(500).json({
        error: error.message
      });
    }

    return res.json({
      count: data.length,
      data
    });
  } catch (error) {
    console.error("States retrieval error:", error);

    return res.status(500).json({
      error: "Could not retrieve states."
    });
  }
});

// Get energy indicators.
app.get("/api/indicators", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("energy_indicators")
      .select("*, states(name, state_code)")
      .order("reporting_year", { ascending: false });

    if (error) {
      return res.status(500).json({
        error: error.message
      });
    }

    return res.json({
      count: data.length,
      data
    });
  } catch (error) {
    console.error("Indicators retrieval error:", error);

    return res.status(500).json({
      error: "Could not retrieve energy indicators."
    });
  }
});

// Get energy projects.
app.get("/api/projects", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("energy_projects")
      .select("*, states(name, state_code)")
      .order("project_name");

    if (error) {
      return res.status(500).json({
        error: error.message
      });
    }

    return res.json({
      count: data.length,
      data
    });
  } catch (error) {
    console.error("Projects retrieval error:", error);

    return res.status(500).json({
      error: "Could not retrieve energy projects."
    });
  }
});

// Dashboard summary.
app.get("/api/summary", async (req, res) => {
  try {
    const { data, error } = await supabase
      .from("energy_indicators")
      .select(
        "electricity_access_pct_synthetic, grid_supply_reliability_pct_synthetic, clean_cooking_access_pct_synthetic"
      );

    if (error) {
      return res.status(500).json({
        error: error.message
      });
    }

    const average = (field) => {
      const values = data
        .map(row => Number(row[field]))
        .filter(value => Number.isFinite(value));

      if (!values.length) return null;

      return Number(
        (
          values.reduce((sum, value) => sum + value, 0) /
          values.length
        ).toFixed(2)
      );
    };

    const {
      count: projectCount,
      error: projectError
    } = await supabase
      .from("energy_projects")
      .select("*", {
        count: "exact",
        head: true
      });

    if (projectError) {
      return res.status(500).json({
        error: projectError.message
      });
    }

    return res.json({
      statesCovered: data.length,
      totalProjects: projectCount,
      averageElectricityAccess:
        average("electricity_access_pct_synthetic"),
      averageGridReliability:
        average("grid_supply_reliability_pct_synthetic"),
      averageCleanCookingAccess:
        average("clean_cooking_access_pct_synthetic"),
      dataNotice:
        "Synthetic demonstration data, not official statistics."
    });
  } catch (error) {
    console.error("Dashboard summary error:", error);

    return res.status(500).json({
      error: "Could not retrieve dashboard summary."
    });
  }
});

// Home endpoint.
app.get("/", (req, res) => {
  res.json({
    name: "Nigeria Energy Intelligence Platform",
    status: "online",
    version: "1.0.0"
  });
});

// Health check.
app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    service: "NEIP API"
  });
});

// Unknown endpoints.
app.use((req, res) => {
  res.status(404).json({
    error: "Endpoint not found"
  });
});

// Central error handler.
app.use((err, req, res, next) => {
  console.error("Backend error:", err);

  if (err instanceof multer.MulterError) {
    return res.status(400).json({
      error: err.code === "LIMIT_FILE_SIZE"
        ? "CSV file must not exceed 5 MB."
        : err.message
    });
  }

  if (err.message === "Only CSV files are allowed.") {
    return res.status(400).json({
      error: err.message
    });
  }

  return res.status(500).json({
    error: "Internal server error."
  });
});

export default app;
