import type { MetadataRoute } from "next";

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    {
      url: "https://tuff-phi.vercel.app/",
      changeFrequency: "weekly",
      priority: 1,
    },
    {
      url: "https://tuff-phi.vercel.app/security",
      changeFrequency: "monthly",
      priority: 0.8,
    },
  ];
}
