import { analyzeSource } from "../../../lib/analyzer";

export async function POST(request) {
  try {
    const body = await request.json();
    const code = typeof body.code === "string" ? body.code : "";
    const language = typeof body.language === "string" ? body.language : "all";

    return Response.json({
      analysis: analyzeSource(code, language)
    });
  } catch {
    return Response.json(
      {
        error: "Invalid request payload."
      },
      { status: 400 }
    );
  }
}
