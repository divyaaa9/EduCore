import secrets
import string
from contextlib import asynccontextmanager
from datetime import date
from typing import List, Optional

import asyncpg
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from auth import (
    create_access_token,
    get_current_user,
    hash_password,
    require_role,
    verify_password,
)
from database import close_pool, get_pool


@asynccontextmanager
async def lifespan(app: FastAPI):
    await get_pool()  # warm the connection pool on startup
    yield
    await close_pool()


app = FastAPI(title="Student Management System API", lifespan=lifespan)

# Allows the Next.js dev server to call this API from the browser. Add your
# deployed frontend's URL here too once you host it (e.g. Vercel).
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "https://edu-core-frontend-theta.vercel.app",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    first_login: bool


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class CreateStudentRequest(BaseModel):
    username: str
    roll_number: str
    full_name: str
    branch_id: str          # UUID of the branch, as a string
    admission_year: int
    current_year: int
    current_semester: int
    date_of_birth: Optional[date] = None
    gender: Optional[str] = None   # 'MALE' | 'FEMALE' | 'OTHER'
    phone: Optional[str] = None
    email: Optional[str] = None
    address: Optional[str] = None


class CreateTeacherRequest(BaseModel):
    username: str
    employee_id: str
    full_name: str
    branch_id: str
    designation: Optional[str] = None
    qualification: Optional[str] = None
    phone: Optional[str] = None
    email: Optional[str] = None


class CreatedAccountResponse(BaseModel):
    user_id: str
    username: str
    temporary_password: str
    role: str


class AttendanceRecord(BaseModel):
    student_id: str      # students.user_id
    status: str           # 'PRESENT' | 'ABSENT' | 'LATE' | 'EXCUSED'


class TakeAttendanceRequest(BaseModel):
    course_offering_id: str
    class_date: date
    records: List[AttendanceRecord]


class MarkRecord(BaseModel):
    student_id: str
    marks_obtained: float
    max_marks: Optional[float] = None   # falls back to exam_types.default_max_marks if omitted


class UploadMarksRequest(BaseModel):
    course_offering_id: str
    exam_type_id: str
    records: List[MarkRecord]


# --- Response models (previously several routes returned raw dicts with no
# response_model, which is why /redoc showed "null" instead of a real schema
# for their 200 responses) ---

class MessageResponse(BaseModel):
    message: str


class ChangePasswordResponse(BaseModel):
    message: str


class MeResponse(BaseModel):
    id: str
    username: str
    role: str


class StudentDashboardResponse(BaseModel):
    roll_number: str
    full_name: str
    current_year: int
    current_semester: int
    branch: str


class StudentCourseResponse(BaseModel):
    course_offering_id: str
    course_code: str
    title: str
    description: Optional[str] = None
    credits: int
    teacher_name: Optional[str] = None
    teacher_email: Optional[str] = None
    term_year: int
    term_name: str


class AttendanceByCourse(BaseModel):
    course_code: str
    title: str
    classes_present: int
    classes_total: int
    attendance_percentage: Optional[float] = None


class AttendanceOverall(BaseModel):
    total_present: int
    total_classes: int
    overall_percentage: Optional[float] = None


class StudentAttendanceResponse(BaseModel):
    by_course: List[AttendanceByCourse]
    overall: Optional[AttendanceOverall] = None


class StudentMarkResponse(BaseModel):
    course_code: str
    title: str
    exam_name: str
    marks_obtained: float
    max_marks: float
    percentage: Optional[float] = None
    term_year: int
    term_name: str


class TeacherCourseResponse(BaseModel):
    course_offering_id: str
    course_code: str
    title: str
    section: str
    course_semester: int
    term_year: int
    term_name: str
    student_year: int
    term_label: str


class RosterEntry(BaseModel):
    enrollment_id: str
    student_id: str
    roll_number: str
    full_name: str


class AttendanceTakenResponse(BaseModel):
    message: str
    class_date: str


class MarksUploadedResponse(BaseModel):
    message: str


class PerformanceEntry(BaseModel):
    roll_number: str
    full_name: str
    exam_name: str
    marks_obtained: float
    max_marks: float


class AdminStudentListEntry(BaseModel):
    user_id: str
    roll_number: str
    full_name: str
    branch: str
    current_semester: int


class ExamTypeEntry(BaseModel):
    id: str
    name: str
    default_max_marks: float


class BranchEntry(BaseModel):
    id: str
    code: str
    name: str


class UpdateStudentRequest(BaseModel):
    full_name: Optional[str] = None
    branch_id: Optional[str] = None
    admission_year: Optional[int] = None
    current_year: Optional[int] = None
    current_semester: Optional[int] = None
    date_of_birth: Optional[date] = None
    gender: Optional[str] = None
    phone: Optional[str] = None
    email: Optional[str] = None
    address: Optional[str] = None


class UpdateTeacherRequest(BaseModel):
    full_name: Optional[str] = None
    branch_id: Optional[str] = None
    designation: Optional[str] = None
    qualification: Optional[str] = None
    phone: Optional[str] = None
    email: Optional[str] = None


def generate_temp_password(length: int = 12) -> str:
    """
    Letters + digits only (no symbols) — avoids the exact connection-string /
    shell-escaping headaches we hit with '#' and '[ ]' during setup, and is
    still plenty strong for a temp password the user must change on first
    login anyway.
    """
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------

@app.post("/auth/login", response_model=LoginResponse)
async def login(payload: LoginRequest):
    """
    The single login page. No role selection — the role comes back from the
    users table lookup and the frontend redirects based on the response.
    """
    pool = await get_pool()
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            select id, username, password_hash, role, first_login, is_active
            from users
            where username = $1
            """,
            payload.username,
        )

    if row is None or not verify_password(payload.password, row["password_hash"]):
        # Same error for "no such user" and "wrong password" — don't leak
        # which one it was.
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not row["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled. Contact your administrator.",
        )

    token = create_access_token(
        user_id=str(row["id"]), username=row["username"], role=row["role"]
    )

    return LoginResponse(
        access_token=token,
        role=row["role"],
        first_login=row["first_login"],
    )


@app.post("/auth/change-password", response_model=ChangePasswordResponse)
async def change_password(payload: ChangePasswordRequest, user: dict = Depends(get_current_user)):
    """
    Any logged-in user (student/teacher/admin) can call this. Required on
    first login for admin-created accounts (see users.first_login).
    """
    pool = await get_pool()
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            "select password_hash from users where id = $1", user["id"]
        )
        if row is None or not verify_password(payload.current_password, row["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Current password is incorrect",
            )

        new_hash = hash_password(payload.new_password)
        await conn.execute(
            """
            update users
            set password_hash = $1, first_login = false, updated_at = now()
            where id = $2
            """,
            new_hash,
            user["id"],
        )

    return {"message": "Password updated successfully"}


@app.get("/auth/me", response_model=MeResponse)
async def me(user: dict = Depends(get_current_user)):
    """Handy for the frontend to confirm who's logged in / re-check role on refresh."""
    return user


# ---------------------------------------------------------------------------
# Student routes
# Every query filters by student_id = <the logged-in student>, taken from
# their JWT — never from a request parameter. A student can only ever see
# their own data, full stop.
# ---------------------------------------------------------------------------

@app.get("/student/dashboard", response_model=StudentDashboardResponse)
async def student_dashboard(user: dict = Depends(require_role("STUDENT"))):
    pool = await get_pool()
    async with pool.acquire() as conn:
        profile = await conn.fetchrow(
            """
            select s.roll_number, s.full_name, s.current_year, s.current_semester, b.name as branch
            from students s
            join branches b on b.id = s.branch_id
            where s.user_id = $1
            """,
            user["id"],
        )
    if profile is None:
        raise HTTPException(status_code=404, detail="Student profile not found")
    return dict(profile)


@app.get("/student/courses", response_model=List[StudentCourseResponse])
async def student_courses(user: dict = Depends(require_role("STUDENT"))):
    """Enrolled courses this student is taking, with the assigned teacher and description."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            select co.id::text as course_offering_id, c.course_code, c.title, c.description,
                   c.credits, t.full_name as teacher_name, t.email as teacher_email,
                   at.year as term_year, at.term as term_name
            from enrollments e
            join course_offerings co on co.id = e.course_offering_id
            join courses c on c.id = co.course_id
            left join teachers t on t.user_id = co.teacher_id
            join academic_terms at on at.id = co.term_id
            where e.student_id = $1
            order by at.year desc, at.term, c.course_code
            """,
            user["id"],
        )
    return [dict(r) for r in rows]


@app.get("/student/attendance", response_model=StudentAttendanceResponse)
async def student_attendance(user: dict = Depends(require_role("STUDENT"))):
    """
    Attendance percentage per enrolled course, computed live from raw
    attendance rows via v_attendance_percentage — never a stored number.
    """
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            select c.course_code, c.title, v.classes_present, v.classes_total,
                   v.attendance_percentage
            from v_attendance_percentage v
            join courses c on c.id = v.course_id
            where v.student_id = $1
            order by c.course_code
            """,
            user["id"],
        )
        overall = await conn.fetchrow(
            """
            select
                sum(classes_present) as total_present,
                sum(classes_total) as total_classes,
                round(100.0 * sum(classes_present) / nullif(sum(classes_total), 0), 2) as overall_percentage
            from v_attendance_percentage
            where student_id = $1
            """,
            user["id"],
        )

    return {
        "by_course": [dict(r) for r in rows],
        "overall": dict(overall) if overall else None,
    }


@app.get("/student/marks", response_model=List[StudentMarkResponse])
async def student_marks(user: dict = Depends(require_role("STUDENT"))):
    """Marks per course per exam type, via v_student_marks_summary. Split by current vs past terms."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            select c.course_code, c.title, v.exam_name, v.marks_obtained,
                   v.max_marks, v.percentage, at.year as term_year, at.term as term_name
            from v_student_marks_summary v
            join courses c on c.id = v.course_id
            join course_offerings co on co.id = v.course_offering_id
            join academic_terms at on at.id = co.term_id
            where v.student_id = $1
            order by at.year desc, at.term, c.course_code, v.exam_name
            """,
            user["id"],
        )
    return [dict(r) for r in rows]


@app.get("/admin/students", response_model=List[AdminStudentListEntry])
async def list_students(user: dict = Depends(require_role("ADMIN"))):
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            select s.user_id::text as user_id, s.roll_number, s.full_name, b.name as branch, s.current_semester
            from students s
            join branches b on b.id = s.branch_id
            order by s.roll_number
            """
        )
    return [dict(r) for r in rows]


@app.get("/admin/branches", response_model=List[BranchEntry])
async def list_branches(admin: dict = Depends(require_role("ADMIN"))):
    """Lookup list for the create-student/create-teacher forms' branch dropdown."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "select id::text as id, code, name from branches order by name"
        )
    return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Admin — account creation
# Only Admin can create Student/Teacher accounts. Each insert spans two
# tables (users + students/teachers), so both writes happen inside a single
# asyncpg transaction: if the second insert fails (e.g. a duplicate
# roll_number), the users row is rolled back too — no orphan login with no
# profile.
# ---------------------------------------------------------------------------

@app.post("/admin/students", response_model=CreatedAccountResponse, status_code=status.HTTP_201_CREATED)
async def create_student(payload: CreateStudentRequest, admin: dict = Depends(require_role("ADMIN"))):
    temp_password = generate_temp_password()
    password_hash = hash_password(temp_password)

    pool = await get_pool()
    async with pool.acquire() as conn:
        async with conn.transaction():
            try:
                user_row = await conn.fetchrow(
                    """
                    insert into users (username, password_hash, role, first_login)
                    values ($1, $2, 'STUDENT', true)
                    returning id
                    """,
                    payload.username,
                    password_hash,
                )

                await conn.execute(
                    """
                    insert into students (
                        user_id, roll_number, full_name, date_of_birth, gender,
                        branch_id, admission_year, current_year, current_semester,
                        phone, email, address
                    )
                    values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                    """,
                    user_row["id"],
                    payload.roll_number,
                    payload.full_name,
                    payload.date_of_birth,
                    payload.gender,
                    payload.branch_id,
                    payload.admission_year,
                    payload.current_year,
                    payload.current_semester,
                    payload.phone,
                    payload.email,
                    payload.address,
                )
            except asyncpg.UniqueViolationError as exc:
                # username, roll_number, or email already exists
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Account not created — duplicate value: {exc.detail or exc}",
                )
            except asyncpg.ForeignKeyViolationError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="branch_id does not match any existing branch",
                )

    return CreatedAccountResponse(
        user_id=str(user_row["id"]),
        username=payload.username,
        temporary_password=temp_password,
        role="STUDENT",
    )


@app.post("/admin/teachers", response_model=CreatedAccountResponse, status_code=status.HTTP_201_CREATED)
async def create_teacher(payload: CreateTeacherRequest, admin: dict = Depends(require_role("ADMIN"))):
    temp_password = generate_temp_password()
    password_hash = hash_password(temp_password)

    pool = await get_pool()
    async with pool.acquire() as conn:
        async with conn.transaction():
            try:
                user_row = await conn.fetchrow(
                    """
                    insert into users (username, password_hash, role, first_login)
                    values ($1, $2, 'TEACHER', true)
                    returning id
                    """,
                    payload.username,
                    password_hash,
                )

                await conn.execute(
                    """
                    insert into teachers (
                        user_id, employee_id, full_name, branch_id,
                        designation, qualification, phone, email
                    )
                    values ($1, $2, $3, $4, $5, $6, $7, $8)
                    """,
                    user_row["id"],
                    payload.employee_id,
                    payload.full_name,
                    payload.branch_id,
                    payload.designation,
                    payload.qualification,
                    payload.phone,
                    payload.email,
                )
            except asyncpg.UniqueViolationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Account not created — duplicate value: {exc.detail or exc}",
                )
            except asyncpg.ForeignKeyViolationError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="branch_id does not match any existing branch",
                )

    return CreatedAccountResponse(
        user_id=str(user_row["id"]),
        username=payload.username,
        temporary_password=temp_password,
        role="TEACHER",
    )


# ---------------------------------------------------------------------------
# Admin — update / delete
# Updates only ever touch the profile tables (students/teachers), never
# username or password — that's what /admin/students POST (create) and the
# person's own /auth/change-password are for. Deletes go through `users`;
# ON DELETE CASCADE on students.user_id / teachers.user_id (and further down
# to enrollments, attendance, marks) means one delete cleans up the full
# chain — no orphaned rows anywhere.
# ---------------------------------------------------------------------------

@app.patch("/admin/students/{user_id}", response_model=MessageResponse)
async def update_student(
    user_id: str, payload: UpdateStudentRequest, admin: dict = Depends(require_role("ADMIN"))
):
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No fields to update")

    set_clauses = [f"{field} = ${i+2}" for i, field in enumerate(updates.keys())]
    values = list(updates.values())

    pool = await get_pool()
    async with pool.acquire() as conn:
        try:
            result = await conn.execute(
                f"""
                update students
                set {", ".join(set_clauses)}, updated_at = now()
                where user_id = $1
                """,
                user_id,
                *values,
            )
        except asyncpg.ForeignKeyViolationError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="branch_id does not match any existing branch")

    if result == "UPDATE 0":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")

    return MessageResponse(message="Student updated")


@app.delete("/admin/students/{user_id}", response_model=MessageResponse)
async def delete_student(user_id: str, admin: dict = Depends(require_role("ADMIN"))):
    pool = await get_pool()
    async with pool.acquire() as conn:
        result = await conn.execute(
            "delete from users where id = $1 and role = 'STUDENT'", user_id
        )

    if result == "DELETE 0":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")

    return MessageResponse(message="Student deleted")


@app.patch("/admin/teachers/{user_id}", response_model=MessageResponse)
async def update_teacher(
    user_id: str, payload: UpdateTeacherRequest, admin: dict = Depends(require_role("ADMIN"))
):
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No fields to update")

    set_clauses = [f"{field} = ${i+2}" for i, field in enumerate(updates.keys())]
    values = list(updates.values())

    pool = await get_pool()
    async with pool.acquire() as conn:
        try:
            result = await conn.execute(
                f"""
                update teachers
                set {", ".join(set_clauses)}, updated_at = now()
                where user_id = $1
                """,
                user_id,
                *values,
            )
        except asyncpg.ForeignKeyViolationError:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="branch_id does not match any existing branch")

    if result == "UPDATE 0":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Teacher not found")

    return MessageResponse(message="Teacher updated")


@app.delete("/admin/teachers/{user_id}", response_model=MessageResponse)
async def delete_teacher(user_id: str, admin: dict = Depends(require_role("ADMIN"))):
    pool = await get_pool()
    async with pool.acquire() as conn:
        result = await conn.execute(
            "delete from users where id = $1 and role = 'TEACHER'", user_id
        )

    if result == "DELETE 0":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Teacher not found")

    return MessageResponse(message="Teacher deleted")


# ---------------------------------------------------------------------------
# Teacher routes
# Every query here filters by co.teacher_id = <the logged-in teacher's id>.
# That's the enforcement point — a teacher can only ever see/touch their own
# offerings, never another teacher's, regardless of what offering_id they
# pass in.
# ---------------------------------------------------------------------------

@app.get("/teacher/exam-types", response_model=List[ExamTypeEntry])
async def list_exam_types(user: dict = Depends(require_role("TEACHER"))):
    """Lookup list for the marks-upload form's exam-type dropdown."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            "select id::text as id, name, default_max_marks from exam_types order by name"
        )
    return [dict(r) for r in rows]


@app.get("/teacher/courses", response_model=List[TeacherCourseResponse])
async def teacher_courses(user: dict = Depends(require_role("TEACHER"))):
    """Offerings assigned to the logged-in teacher, this and past terms."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            select co.id::text as course_offering_id, c.course_code, c.title,
                   co.section, c.semester as course_semester,
                   t.year as term_year, t.term as term_name
            from course_offerings co
            join courses c on c.id = co.course_id
            join academic_terms t on t.id = co.term_id
            where co.teacher_id = $1
            order by t.year desc, t.term, c.course_code
            """,
            user["id"],
        )

    result = []
    for r in rows:
        row = dict(r)
        # semesters 1-2 -> year 1, 3-4 -> year 2, 5-6 -> year 3, 7-8 -> year 4
        row["student_year"] = (row["course_semester"] + 1) // 2
        row["term_label"] = f"{row['term_name'].title()} {row['term_year']}"
        result.append(row)
    return result


@app.get("/teacher/courses/{course_offering_id}/roster", response_model=List[RosterEntry])
async def course_roster(course_offering_id: str, user: dict = Depends(require_role("TEACHER"))):
    """Enrolled students for one of the teacher's own offerings."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        owns = await conn.fetchval(
            "select 1 from course_offerings where id = $1 and teacher_id = $2",
            course_offering_id, user["id"],
        )
        if not owns:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your course offering")

        rows = await conn.fetch(
            """
            select e.id::text as enrollment_id, s.user_id::text as student_id,
                   s.roll_number, s.full_name
            from enrollments e
            join students s on s.user_id = e.student_id
            where e.course_offering_id = $1
            order by s.roll_number
            """,
            course_offering_id,
        )
    return [dict(r) for r in rows]


@app.post("/teacher/attendance", response_model=AttendanceTakenResponse)
async def take_attendance(payload: TakeAttendanceRequest, user: dict = Depends(require_role("TEACHER"))):
    """
    Take or update attendance for one class date. Upsert: re-submitting the
    same offering + date overwrites the previous status for each student
    instead of erroring (attendance.uq_attendance is (enrollment_id, class_date)).
    """
    pool = await get_pool()
    async with pool.acquire() as conn:
        owns = await conn.fetchval(
            "select 1 from course_offerings where id = $1 and teacher_id = $2",
            payload.course_offering_id, user["id"],
        )
        if not owns:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your course offering")

        async with conn.transaction():
            written = 0
            for record in payload.records:
                enrollment_id = await conn.fetchval(
                    "select id from enrollments where student_id = $1 and course_offering_id = $2",
                    record.student_id, payload.course_offering_id,
                )
                if enrollment_id is None:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Student {record.student_id} is not enrolled in this offering",
                    )

                await conn.execute(
                    """
                    insert into attendance (enrollment_id, class_date, status, marked_by)
                    values ($1, $2, $3, $4)
                    on conflict (enrollment_id, class_date)
                    do update set status = excluded.status, marked_by = excluded.marked_by
                    """,
                    enrollment_id, payload.class_date, record.status, user["id"],
                )
                written += 1

    return {"message": f"Attendance recorded for {written} student(s)", "class_date": str(payload.class_date)}


@app.post("/teacher/marks", response_model=MarksUploadedResponse)
async def upload_marks(payload: UploadMarksRequest, user: dict = Depends(require_role("TEACHER"))):
    """
    Upload or update marks for one exam type across a class. Upsert on
    (enrollment_id, exam_type_id), same pattern as attendance.
    """
    pool = await get_pool()
    async with pool.acquire() as conn:
        owns = await conn.fetchval(
            "select 1 from course_offerings where id = $1 and teacher_id = $2",
            payload.course_offering_id, user["id"],
        )
        if not owns:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your course offering")

        default_max = await conn.fetchval(
            "select default_max_marks from exam_types where id = $1", payload.exam_type_id
        )
        if default_max is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown exam_type_id")

        async with conn.transaction():
            written = 0
            for record in payload.records:
                enrollment_id = await conn.fetchval(
                    "select id from enrollments where student_id = $1 and course_offering_id = $2",
                    record.student_id, payload.course_offering_id,
                )
                if enrollment_id is None:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"Student {record.student_id} is not enrolled in this offering",
                    )

                max_marks = record.max_marks if record.max_marks is not None else float(default_max)
                if record.marks_obtained > max_marks:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail=f"marks_obtained ({record.marks_obtained}) exceeds max_marks ({max_marks}) for student {record.student_id}",
                    )

                await conn.execute(
                    """
                    insert into marks (enrollment_id, exam_type_id, marks_obtained, max_marks, graded_by)
                    values ($1, $2, $3, $4, $5)
                    on conflict (enrollment_id, exam_type_id)
                    do update set marks_obtained = excluded.marks_obtained,
                                  max_marks = excluded.max_marks,
                                  graded_by = excluded.graded_by,
                                  graded_at = now()
                    """,
                    enrollment_id, payload.exam_type_id, record.marks_obtained, max_marks, user["id"],
                )
                written += 1

    return {"message": f"Marks recorded for {written} student(s)"}


@app.get("/teacher/courses/{course_offering_id}/performance", response_model=List[PerformanceEntry])
async def course_performance(course_offering_id: str, user: dict = Depends(require_role("TEACHER"))):
    """Marks summary across all students in one of the teacher's offerings."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        owns = await conn.fetchval(
            "select 1 from course_offerings where id = $1 and teacher_id = $2",
            course_offering_id, user["id"],
        )
        if not owns:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not your course offering")

        rows = await conn.fetch(
            """
            select s.roll_number, s.full_name, et.name as exam_name,
                   m.marks_obtained, m.max_marks
            from marks m
            join enrollments e on e.id = m.enrollment_id
            join students s on s.user_id = e.student_id
            join exam_types et on et.id = m.exam_type_id
            where e.course_offering_id = $1
            order by s.roll_number, et.name
            """,
            course_offering_id,
        )
    return [dict(r) for r in rows]
