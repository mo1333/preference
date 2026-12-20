
const OWNER = "mo1333";
const REPO = "preference";
const BRANCH = "main";
const FILE = "preferenc.csv";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS"
};

function response(data, status=200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {...corsHeaders,"Content-Type":"application/json"}
  });
}

function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    {name:"HMAC",hash:"SHA-256"},false,["sign"]
  );
  return bytesToBase64(new Uint8Array(
    await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(value))
  ));
}

async function createToken(secret) {
  const payload = bytesToBase64(
    new TextEncoder().encode(JSON.stringify({
      exp:Date.now()+12*60*60*1000
    }))
  );
  return payload+"."+await sign(payload,secret);
}

async function validToken(request, secret) {
  const token=request.headers.get("Authorization")?.replace("Bearer ","");
  if(!token) return false;

  const parts=token.split(".");
  if(parts.length!==2) return false;

  const expected=await sign(parts[0],secret);
  if(expected!==parts[1]) return false;

  try {
    const payload=JSON.parse(
      new TextDecoder().decode(base64ToBytes(parts[0]))
    );
    return payload.exp>Date.now();
  } catch {
    return false;
  }
}

function githubHeaders(env) {
  return {
    "Authorization":`Bearer ${env.GITHUB_TOKEN}`,
    "Accept":"application/vnd.github+json",
    "X-GitHub-Api-Version":"2022-11-28"
  };
}

function githubUrl() {
  return `https://api.github.com/repos/${OWNER}/${REPO}/contents/${FILE}`;
}

async function getGithubFile(env) {
  const res=await fetch(
    githubUrl()+"?ref="+BRANCH,
    {headers:githubHeaders(env)}
  );

  if(res.status===404) return {sha:null,content:null};
  if(!res.ok) {
    const detail = await res.text();
    throw new Error(
      "GitHub-Lesefehler: " + res.status + " – " + detail
    );
  }

  const data=await res.json();
  const bytes=base64ToBytes(data.content.replace(/\n/g,""));

  return {
    sha:data.sha,
    content:new TextDecoder().decode(bytes)
  };
}

export default {
  async fetch(request,env) {
    if(request.method==="OPTIONS") {
      return new Response(null,{headers:corsHeaders});
    }

    const url=new URL(request.url);

    try {
      if(url.pathname==="/api/login" && request.method==="POST") {
        const {password}=await request.json();

        if(typeof password!=="string" ||
           password!==env.APP_PASSWORD) {
          return response({error:"Falsches Passwort"},401);
        }

        return response({
          token:await createToken(env.AUTH_SECRET)
        });
      }

      if(!await validToken(request,env.AUTH_SECRET)) {
        return response({error:"Nicht angemeldet"},401);
      }

      if(url.pathname==="/api/state" && request.method==="GET") {
        const file=await getGithubFile(env);
        return response(file);
      }

      if(url.pathname==="/api/save" && request.method==="POST") {
        const {csv,sha}=await request.json();

        if(typeof csv!=="string" ||
           !csv.startsWith("id,created_at,dealer,")) {
          return response({error:"Ungültige CSV"},400);
        }

        // Versionsprüfung gegen parallele Änderungen
        const current=await getGithubFile(env);

        if(current.sha!==sha) {
          return response({
            error:"CONFLICT",
            message:"Der Spielstand wurde zwischenzeitlich geändert.",
            sha:current.sha,
            csv:current.content
          },409);
        }

        const encoded=bytesToBase64(
          new TextEncoder().encode(csv)
        );

        const githubResponse=await fetch(githubUrl(),{
          method:"PUT",
          headers:{
            ...githubHeaders(env),
            "Content-Type":"application/json"
          },
          body:JSON.stringify({
            message:"Preferans-Spielstand aktualisiert",
            content:encoded,
            branch:BRANCH,
            ...(current.sha?{sha:current.sha}:{})
          })
        });

        if(!githubResponse.ok) {
          const detail=await githubResponse.text();
          return response({
            error:"GitHub-Speicherfehler",
            detail
          },500);
        }

        const saved=await githubResponse.json();

        return response({
          success:true,
          sha:saved.content.sha
        });
      }

      return response({error:"Unbekannter Endpunkt"},404);

    } catch(error) {
      return response({error:error.message},500);
    }
  }
};
