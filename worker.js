export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method;

    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };

    if (method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    const jsonResponse = (data, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { ...corsHeaders, "Content-Type": "application/json" },
      });

    // Helper: Konversi token sederhana berbasis HMAC-SHA256
    async function signToken(payload) {
      const secret = env.AUTH_SECRET || "cs77-fallback-secret-ganti-di-worker";
      const enc = new TextEncoder();
      const key = await crypto.subtle.importKey(
        "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
      );
      const data = btoa(JSON.stringify(payload));
      const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
      const sigHex = Array.from(new Uint8Array(sig)).map(b => b.toString(16).padStart(2, "0")).join("");
      return `${data}.${sigHex}`;
    }

    async function verifyAuth(req) {
      const authHeader = req.headers.get("Authorization") || "";
      if (!authHeader.startsWith("Bearer ")) return false;
      const token = authHeader.slice(7);
      const [data, sigHex] = token.split(".");
      if (!data || !sigHex) return false;
      const payload = JSON.parse(atob(data));
      if (Date.now() > payload.exp) return false;
      const expected = await signToken(payload);
      return expected === token;
    }

    // Helper: Ambil data store dari KV dengan default awal
    async function getStore() {
      const raw = await env.CS77_KV.get("cs77_data");
      if (raw) return JSON.parse(raw);
      return {
        settings: {
          logoUrl: "",
          logoMode: "link",
          aboutTitle: "Tentang Project CS77",
          aboutContent: "Project CS77 adalah pusat ekosistem aplikasi web dan otomasi yang dirancang oleh Cah Sragen 77 (Yudi Dwiranto) untuk mempercepat operasional toko ritel, analisis data penjualan, laporan keuangan, dan pekerjaan harian."
        },
        apps: [
          {
            id: "app-1",
            name: "Analisis Data Penjualan & Closing",
            category: "analisis data toko",
            sourceType: "link",
            sourceValue: "https://cahsragen77.github.io/analisis_data_Penjualan/",
            description: "Ekstrak SQL dump dari arsip .rar/sql menjadi JSON, verifikasi setoran kasir, dan audit log cabang toko.",
            isFeatured: true
          },
          {
            id: "app-2",
            name: "Laporan Kas SMP Pasundan 3",
            category: "laporan keuangan",
            sourceType: "link",
            sourceValue: "https://cahsragen77.github.io/info_keuangan_smpas3_7f/",
            description: "Dashboard tabungan siswa, Buku Kas Umum (BKU), scan QR NIS, dan sinkronisasi Google Sheets.",
            isFeatured: true
          },
          {
            id: "app-3",
            name: "Amanda Mart Storefront",
            category: "entry data",
            sourceType: "link",
            sourceValue: "https://cahsragen77.github.io/a-mart-kolmas/#home",
            description: "Prototipe etalase e-commerce dan manajemen produk ritel yang responsif untuk perangkat mobile.",
            isFeatured: true
          },
          {
            id: "app-4",
            name: "Portfolio & CV CS77",
            category: "lain-lain",
            sourceType: "link",
            sourceValue: "https://my-portocv.pages.dev/",
            description: "Profil profesional dan katalog proyek yang dilindungi autentikasi PIN melalui Cloudflare Pages Functions.",
            isFeatured: false
          }
        ]
      };
    }

    // 1. GET Public Data (Sinkronisasi real-time ke semua perangkat)
    if (url.pathname === "/api/data" && method === "GET") {
      const store = await getStore();
      return jsonResponse(store);
    }

    // 2. POST Admin Login
    if (url.pathname === "/api/login" && method === "POST") {
      const { username, password } = await request.json();
      if (username === env.ADMIN_USER && password === env.ADMIN_PASS) {
        const token = await signToken({ user: username, exp: Date.now() + 86400000 });
        return jsonResponse({ success: true, token });
      }
      return jsonResponse({ success: false, message: "Username atau password salah!" }, 401);
    }

    // 3. POST/PUT Save App (Protected)
    if (url.pathname === "/api/apps" && (method === "POST" || method === "PUT")) {
      if (!(await verifyAuth(request))) return jsonResponse({ error: "Unauthorized" }, 401);
      const body = await request.json();
      const store = await getStore();

      if (body.id) {
        const idx = store.apps.findIndex(a => a.id === body.id);
        if (idx > -1) store.apps[idx] = { ...store.apps[idx], ...body };
        else store.apps.unshift(body);
      } else {
        body.id = "app-" + Date.now();
        store.apps.unshift(body);
      }

      await env.CS77_KV.put("cs77_data", JSON.stringify(store));
      return jsonResponse({ success: true, apps: store.apps });
    }

    // 4. DELETE App (Protected)
    if (url.pathname.startsWith("/api/apps/") && method === "DELETE") {
      if (!(await verifyAuth(request))) return jsonResponse({ error: "Unauthorized" }, 401);
      const id = url.pathname.split("/").pop();
      const store = await getStore();
      store.apps = store.apps.filter(a => a.id !== id);
      await env.CS77_KV.put("cs77_data", JSON.stringify(store));
      return jsonResponse({ success: true, apps: store.apps });
    }

    // 5. PUT Settings: Logo & Tentang CS77 (Protected)
    if (url.pathname === "/api/settings" && method === "PUT") {
      if (!(await verifyAuth(request))) return jsonResponse({ error: "Unauthorized" }, 401);
      const body = await request.json();
      const store = await getStore();
      store.settings = { ...store.settings, ...body };
      await env.CS77_KV.put("cs77_data", JSON.stringify(store));
      return jsonResponse({ success: true, settings: store.settings });
    }
        // Helper: Escape karakter XML agar sitemap selalu valid
    const escapeXml = (str = "") =>
      String(str)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&apos;");

    // 6. GET Dynamic Sitemap XML (Sinkron dengan data KV)
    if (url.pathname === "/sitemap.xml" && method === "GET") {
      const store = await getStore();
      const baseUrl = `${url.protocol}//${url.host}`;
      const today = new Date().toISOString().slice(0, 10);

      const staticUrls = [
        { loc: `${baseUrl}/`, priority: "1.0", changefreq: "daily" },
        { loc: `${baseUrl}/?kategori=analisis-data-toko`, priority: "0.8", changefreq: "weekly" },
        { loc: `${baseUrl}/?kategori=laporan-keuangan`, priority: "0.8", changefreq: "weekly" },
        { loc: `${baseUrl}/?kategori=entry-data`, priority: "0.8", changefreq: "weekly" },
        { loc: `${baseUrl}/?kategori=kerja-harian`, priority: "0.8", changefreq: "weekly" },
        { loc: `${baseUrl}/?kategori=lain-lain`, priority: "0.7", changefreq: "weekly" },
        { loc: `${baseUrl}/?halaman=tentang-cs77`, priority: "0.7", changefreq: "monthly" },
        { loc: `${baseUrl}/#kerjasama`, priority: "0.6", changefreq: "monthly" },
      ];

      const appUrls = (store.apps || [])
        .filter((app) => app.sourceType === "link" && /^https?:\/\//i.test(app.sourceValue || ""))
        .map((app) => ({
          loc: `${baseUrl}/?app=${encodeURIComponent(app.id)}`,
          priority: app.isFeatured ? "0.9" : "0.6",
          changefreq: "weekly",
          title: app.name,
        }));

      const xmlEntries = [...staticUrls, ...appUrls]
        .map(
          (item) => `  <url>
    <loc>${escapeXml(item.loc)}</loc>
    <lastmod>${today}</lastmod>
    <changefreq>${item.changefreq}</changefreq>
    <priority>${item.priority}</priority>
  </url>`
        )
        .join("\n");

      const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${xmlEntries}
</urlset>`;

      return new Response(xml, {
        status: 200,
        headers: {
          ...corsHeaders,
          "Content-Type": "application/xml; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    }


    return env.ASSETS.fetch(request);
  }
};
