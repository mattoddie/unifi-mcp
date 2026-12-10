import { defineRouteMiddleware } from "@astrojs/starlight/route-data";

// Starlight sets og:title to the bare page title ("Configuration"), so a docs
// link shared on social media doesn't say which project it's from. Use the
// page's <title> instead, which includes the site name (or the page's own title).
export const onRequest = defineRouteMiddleware((context) => {
  const { head } = context.locals.starlightRoute;
  const title = head.findLast((tag) => tag.tag === "title")?.content;
  if (!title) return;
  for (const tag of head) {
    const key = tag.attrs?.property ?? tag.attrs?.name;
    if ((key === "og:title" || key === "twitter:title") && tag.attrs) tag.attrs.content = title;
  }
});
