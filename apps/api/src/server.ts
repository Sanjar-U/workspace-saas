import path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import dotenv from "dotenv";
dotenv.config({ path: path.resolve(process.cwd(), "../../.env") });
import express, { Request, Response, NextFunction } from "express";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { z } from "zod";
import { prisma } from "@workspace/database";

const app = express();
app.disable("x-powered-by");
app.use(helmet());
app.use(cors({ origin: process.env.WEB_ORIGIN ?? "http://localhost:5173", credentials: true }));
app.use(express.json({ limit: "1mb" }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, limit: 300, standardHeaders: true, legacyHeaders: false }));

const JWT_SECRET = process.env.SESSION_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.warn("SESSION_SECRET must be at least 32 characters. Auth routes will reject requests until configured.");
}
type AuthRequest = Request & { user?: { id: string; email: string } };
const auth = (req: AuthRequest, res: Response, next: NextFunction) => {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
  if (!token || !JWT_SECRET) return res.status(401).json({ error: "Authentication required" });
  try {
    const payload = jwt.verify(token, JWT_SECRET) as { sub: string; email: string };
    req.user = { id: payload.sub, email: payload.email };
    next();
  } catch { return res.status(401).json({ error: "Invalid or expired session" }); }
};
const asyncRoute = (fn: (req: AuthRequest, res: Response) => Promise<unknown>) =>
  (req: Request, res: Response, next: NextFunction) => Promise.resolve(fn(req as AuthRequest, res)).catch(next);

const registerSchema = z.object({
  email: z.string().email().max(254).transform(v => v.toLowerCase()),
  name: z.string().trim().min(2).max(80),
  password: z.string().min(10).max(128)
});
const loginSchema = z.object({ email: z.string().email(), password: z.string().min(1).max(128) });
const orgSchema = z.object({ name: z.string().trim().min(2).max(80), slug: z.string().trim().min(2).max(48).regex(/^[a-z0-9-]+$/) });
const projectSchema = z.object({ name: z.string().trim().min(2).max(120), description: z.string().max(4000).optional() });
const taskSchema = z.object({
  title: z.string().trim().min(2).max(200),
  description: z.string().max(10000).optional(),
  status: z.enum(["TODO", "IN_PROGRESS", "IN_REVIEW", "DONE", "BLOCKED"]).optional(),
  priority: z.enum(["LOW", "MEDIUM", "HIGH", "URGENT"]).optional(),
  dueAt: z.string().datetime().optional()
});


const orgUpdateSchema = z.object({ name: z.string().trim().min(2).max(80), description: z.string().max(2000).optional(), timezone: z.string().max(80).optional(), language: z.enum(["ru", "en", "uz"]).optional() });
const profileSchema = z.object({ name: z.string().trim().min(2).max(80) });
const inviteSchema = z.object({ email: z.string().email().max(254).transform(v => v.toLowerCase()), role: z.enum(["ADMIN", "MANAGER", "EMPLOYEE", "GUEST"]).default("EMPLOYEE") });
const hashToken = (value: string) => createHash("sha256").update(value).digest("hex");

async function membership(userId: string, organizationId: string) {
  return prisma.membership.findUnique({ where: { userId_organizationId: { userId, organizationId } } });
}
async function audit(organizationId: string, actorUserId: string, action: string, entityType: string, entityId?: string) {
  await prisma.auditLog.create({ data: { organizationId, actorUserId, action, entityType, entityId } });
}

app.get("/api/health", asyncRoute(async (_req, res) => {
  await prisma.$queryRaw`SELECT 1`;
  return res.json({ status: "ok", database: "connected", version: "0.3.0" });
}));

app.post("/api/auth/register", asyncRoute(async (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid registration data", details: parsed.error.flatten() });
  if (!JWT_SECRET) return res.status(503).json({ error: "Authentication is not configured" });
  const existing = await prisma.user.findUnique({ where: { email: parsed.data.email } });
  if (existing) return res.status(409).json({ error: "An account with this email already exists" });
  const passwordHash = await bcrypt.hash(parsed.data.password, 12);
  const user = await prisma.user.create({ data: { email: parsed.data.email, name: parsed.data.name, passwordHash } });
  const token = jwt.sign({ email: user.email }, JWT_SECRET, { subject: user.id, expiresIn: "8h" });
  return res.status(201).json({ token, user: { id: user.id, email: user.email, name: user.name } });
}));

app.post("/api/auth/login", asyncRoute(async (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid credentials format" });
  if (!JWT_SECRET) return res.status(503).json({ error: "Authentication is not configured" });
  const user = await prisma.user.findUnique({ where: { email: parsed.data.email.toLowerCase() } });
  if (!user || !(await bcrypt.compare(parsed.data.password, user.passwordHash))) return res.status(401).json({ error: "Email or password is incorrect" });
  const token = jwt.sign({ email: user.email }, JWT_SECRET, { subject: user.id, expiresIn: "8h" });
  return res.json({ token, user: { id: user.id, email: user.email, name: user.name } });
}));

app.get("/api/me", auth, asyncRoute(async (req, res) => {
  const user = await prisma.user.findUnique({ where: { id: req.user!.id }, select: { id: true, email: true, name: true, avatarUrl: true, memberships: { include: { organization: true } } } });
  if (!user) return res.status(404).json({ error: "User not found" });
  return res.json(user);
}));

app.patch("/api/me", auth, asyncRoute(async (req, res) => {
  const parsed = profileSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid profile" });
  return res.json(await prisma.user.update({ where: { id: req.user!.id }, data: parsed.data, select: { id: true, name: true, email: true } }));
}));

app.post("/api/organizations", auth, asyncRoute(async (req, res) => {
  const parsed = orgSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid organization data", details: parsed.error.flatten() });
  const org = await prisma.organization.create({
    data: { ...parsed.data, members: { create: { userId: req.user!.id, role: "OWNER" } } }
  });
  await audit(org.id, req.user!.id, "ORGANIZATION_CREATED", "Organization", org.id);
  return res.status(201).json(org);
}));

app.get("/api/organizations", auth, asyncRoute(async (req, res) => {
  const rows = await prisma.membership.findMany({ where: { userId: req.user!.id }, include: { organization: true } });
  return res.json(rows.map(x => ({ ...x.organization, role: x.role })));
}));

app.patch("/api/organizations/:orgId", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member || !["OWNER", "ADMIN"].includes(member.role)) return res.status(403).json({ error: "Only owners and admins can change organization settings" });
  const parsed = orgUpdateSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid organization settings", details: parsed.error.flatten() });
  const updated = await prisma.organization.update({ where: { id: req.params.orgId }, data: parsed.data });
  await audit(updated.id, req.user!.id, "ORGANIZATION_UPDATED", "Organization", updated.id);
  return res.json(updated);
}));

app.get("/api/organizations/:orgId/members", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member) return res.status(403).json({ error: "Access denied" });
  const rows = await prisma.membership.findMany({ where: { organizationId: req.params.orgId }, include: { user: { select: { id: true, name: true, email: true, createdAt: true } } }, orderBy: { joinedAt: "asc" } });
  return res.json(rows.map(row => ({ id: row.id, role: row.role, joinedAt: row.joinedAt, user: row.user })));
}));

app.get("/api/organizations/:orgId/invitations", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member || !["OWNER", "ADMIN"].includes(member.role)) return res.status(403).json({ error: "Insufficient permissions" });
  return res.json(await prisma.invitation.findMany({ where: { organizationId: req.params.orgId, revokedAt: null }, select: { id: true, email: true, role: true, expiresAt: true, acceptedAt: true, createdAt: true }, orderBy: { createdAt: "desc" } }));
}));

app.post("/api/organizations/:orgId/invitations", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member || !["OWNER", "ADMIN"].includes(member.role)) return res.status(403).json({ error: "Only owners and admins can invite members" });
  const parsed = inviteSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid invitation" });
  const existing = await prisma.user.findUnique({ where: { email: parsed.data.email } });
  if (existing && await membership(existing.id, req.params.orgId)) return res.status(409).json({ error: "This user is already a member" });
  const rawToken = randomBytes(32).toString("hex");
  const invitation = await prisma.invitation.create({ data: { email: parsed.data.email, role: parsed.data.role, organizationId: req.params.orgId, tokenHash: hashToken(rawToken), expiresAt: new Date(Date.now() + 7 * 86400000) } });
  await audit(req.params.orgId, req.user!.id, "INVITATION_CREATED", "Invitation", invitation.id);
  return res.status(201).json({ id: invitation.id, email: invitation.email, role: invitation.role, expiresAt: invitation.expiresAt, inviteToken: rawToken });
}));

app.post("/api/invitations/accept", auth, asyncRoute(async (req, res) => {
  const token = z.string().min(20).safeParse(req.body?.token);
  if (!token.success) return res.status(400).json({ error: "Invalid invitation token" });
  const user = await prisma.user.findUnique({ where: { id: req.user!.id } });
  const invitation = await prisma.invitation.findUnique({ where: { tokenHash: hashToken(token.data) } });
  if (!user || !invitation || invitation.revokedAt || invitation.acceptedAt || invitation.expiresAt < new Date() || invitation.email !== user.email) return res.status(400).json({ error: "Invitation is invalid, expired, or belongs to another email" });
  await prisma.$transaction([prisma.membership.create({ data: { userId: user.id, organizationId: invitation.organizationId, role: invitation.role } }), prisma.invitation.update({ where: { id: invitation.id }, data: { acceptedAt: new Date() } })]);
  await audit(invitation.organizationId, user.id, "INVITATION_ACCEPTED", "Invitation", invitation.id);
  return res.json({ success: true, organizationId: invitation.organizationId });
}));

app.delete("/api/organizations/:orgId/invitations/:invitationId", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member || !["OWNER", "ADMIN"].includes(member.role)) return res.status(403).json({ error: "Insufficient permissions" });
  await prisma.invitation.updateMany({ where: { id: req.params.invitationId, organizationId: req.params.orgId, acceptedAt: null }, data: { revokedAt: new Date() } });
  return res.json({ success: true });
}));

app.get("/api/organizations/:orgId/search", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member) return res.status(403).json({ error: "Access denied" });
  const q = String(req.query.q || "").trim().slice(0, 100);
  if (q.length < 2) return res.json({ projects: [], tasks: [] });
  const [projects, tasks] = await Promise.all([
    prisma.project.findMany({ where: { organizationId: req.params.orgId, archivedAt: null, name: { contains: q } }, take: 10 }),
    prisma.task.findMany({ where: { project: { organizationId: req.params.orgId }, title: { contains: q } }, include: { project: { select: { id: true, name: true } } }, take: 20 })
  ]);
  return res.json({ projects, tasks });
}));

app.get("/api/organizations/:orgId/projects", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member) return res.status(403).json({ error: "Access denied" });
  const projects = await prisma.project.findMany({ where: { organizationId: req.params.orgId, archivedAt: null }, include: { _count: { select: { tasks: true } } }, orderBy: { updatedAt: "desc" } });
  return res.json(projects);
}));

app.post("/api/organizations/:orgId/projects", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member || !["OWNER", "ADMIN", "MANAGER"].includes(member.role)) return res.status(403).json({ error: "Insufficient permissions" });
  const parsed = projectSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid project", details: parsed.error.flatten() });
  const project = await prisma.project.create({ data: { ...parsed.data, organizationId: req.params.orgId } });
  await audit(req.params.orgId, req.user!.id, "PROJECT_CREATED", "Project", project.id);
  return res.status(201).json(project);
}));

app.patch("/api/projects/:projectId", auth, asyncRoute(async (req, res) => {
  const project = await prisma.project.findUnique({ where: { id: req.params.projectId } });
  if (!project) return res.status(404).json({ error: "Project not found" });
  const member = await membership(req.user!.id, project.organizationId);
  if (!member || !["OWNER", "ADMIN", "MANAGER"].includes(member.role)) return res.status(403).json({ error: "Insufficient permissions" });
  const parsed = projectSchema.partial().safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid project" });
  const updated = await prisma.project.update({ where: { id: project.id }, data: parsed.data });
  await audit(project.organizationId, req.user!.id, "PROJECT_UPDATED", "Project", project.id);
  return res.json(updated);
}));

app.delete("/api/projects/:projectId", auth, asyncRoute(async (req, res) => {
  const project = await prisma.project.findUnique({ where: { id: req.params.projectId } });
  if (!project) return res.status(404).json({ error: "Project not found" });
  const member = await membership(req.user!.id, project.organizationId);
  if (!member || !["OWNER", "ADMIN", "MANAGER"].includes(member.role)) return res.status(403).json({ error: "Insufficient permissions" });
  await prisma.project.update({ where: { id: project.id }, data: { archivedAt: new Date() } });
  await audit(project.organizationId, req.user!.id, "PROJECT_ARCHIVED", "Project", project.id);
  return res.json({ success: true });
}));

app.get("/api/projects/:projectId/tasks", auth, asyncRoute(async (req, res) => {
  const project = await prisma.project.findUnique({ where: { id: req.params.projectId } });
  if (!project || !(await membership(req.user!.id, project.organizationId))) return res.status(404).json({ error: "Project not found" });
  return res.json(await prisma.task.findMany({ where: { projectId: project.id }, include: { assignees: { include: { user: { select: { id: true, name: true, email: true } } } } }, orderBy: { createdAt: "desc" } }));
}));

app.post("/api/projects/:projectId/tasks", auth, asyncRoute(async (req, res) => {
  const project = await prisma.project.findUnique({ where: { id: req.params.projectId } });
  if (!project || !(await membership(req.user!.id, project.organizationId))) return res.status(404).json({ error: "Project not found" });
  const parsed = taskSchema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid task", details: parsed.error.flatten() });
  const { dueAt, ...rest } = parsed.data;
  const task = await prisma.task.create({ data: { ...rest, dueAt: dueAt ? new Date(dueAt) : undefined, projectId: project.id, creatorId: req.user!.id } });
  await audit(project.organizationId, req.user!.id, "TASK_CREATED", "Task", task.id);
  return res.status(201).json(task);
}));

app.patch("/api/tasks/:taskId", auth, asyncRoute(async (req, res) => {
  const task = await prisma.task.findUnique({ where: { id: req.params.taskId }, include: { project: true } });
  if (!task || !(await membership(req.user!.id, task.project.organizationId))) return res.status(404).json({ error: "Task not found" });
  const parsed = taskSchema.partial().safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid task update", details: parsed.error.flatten() });
  const { dueAt, ...rest } = parsed.data;
  const updated = await prisma.task.update({ where: { id: task.id }, data: { ...rest, ...(dueAt ? { dueAt: new Date(dueAt) } : {}) } });
  await audit(task.project.organizationId, req.user!.id, "TASK_UPDATED", "Task", task.id);
  return res.json(updated);
}));

app.delete("/api/tasks/:taskId", auth, asyncRoute(async (req, res) => {
  const task = await prisma.task.findUnique({ where: { id: req.params.taskId }, include: { project: true } });
  if (!task || !(await membership(req.user!.id, task.project.organizationId))) return res.status(404).json({ error: "Task not found" });
  await prisma.task.delete({ where: { id: task.id } });
  await audit(task.project.organizationId, req.user!.id, "TASK_DELETED", "Task", task.id);
  return res.json({ success: true });
}));

app.get("/api/organizations/:orgId/audit", auth, asyncRoute(async (req, res) => {
  const member = await membership(req.user!.id, req.params.orgId);
  if (!member) return res.status(403).json({ error: "Access denied" });
  return res.json(await prisma.auditLog.findMany({ where: { organizationId: req.params.orgId }, orderBy: { createdAt: "desc" }, take: 100 }));
}));

app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
  console.error(err);
  return res.status(500).json({ error: "Internal server error" });
});

const port = Number(process.env.PORT ?? 4000);
app.listen(port, "127.0.0.1", () => console.log(`WORKSPACE API listening on http://127.0.0.1:${port}`));
