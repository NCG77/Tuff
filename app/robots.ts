import type { MetadataRoute } from "next";

export default function robots(): MetadataRoute.Robots {
  return {
    rules: [
      {
        userAgent: "*",
        allow: ["/", "/security"],
        disallow: ["/src/main_page", "/api/"],
      },
    ],
    sitemap: "https://tuff-phi.vercel.app/sitemap.xml",
    host: "https://tuff-phi.vercel.app",
  };
}
