const express = require("express")
const cors = require("cors");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
require("dotenv").config()
const { MongoClient, ServerApiVersion } = require("mongodb");
const app = express();
const port = process.env.PORT || 3000;
const { ObjectId } = require("mongodb");
const admin = require("firebase-admin");


const { GoogleGenAI } = require("@google/genai");
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

// // AI Chatbot Route
// app.post("/api/chat", async (req, res) => {
//   try {
//     const { message, history = [] } = req.body;

//     if (!message || !message.trim()) {
//       return res.status(400).json({ error: "Message is required" });
//     }

//     const formattedHistory = Array.isArray(history)
//       ? history.map((msg) => ({
//           role: msg.sender === "user" ? "user" : "model",
//           parts: [{ text: msg.text }],
//         }))
//       : [];

//     const response = await ai.models.generateContent({
//       model: "gemini-3.8-flash",
//       contents: [
//         ...formattedHistory,
//         {
//           role: "user",
//           parts: [{ text: message }],
//         },
//       ],
//       config: {
//         systemInstruction:
//           "You are ScholarStream AI Assistant. Help students find scholarships, understand eligibility, application steps, deadlines, documents (SOP, LOR, transcripts, IELTS/TOEFL), and use the ScholarStream platform. Keep answers clear, helpful, and concise. Reply in the same language the user uses (Bangla or English).",
//       },
//     });

//     res.json({ reply: response.text });
//   } catch (error) {
//     console.error("AI Chat Error:", error);
//     res.status(500).json({ error: "Failed to generate AI response" });
//   }
// });

// AI Chatbot Route
app.post("/api/chat", async (req, res) => {
  try {
    const { message, history = [] } = req.body;

    if (!message || !message.trim()) {
      return res.status(400).json({ error: "Message is required" });
    }

    const formattedHistory = Array.isArray(history)
      ? history
          .filter((msg) => msg && typeof msg.text === "string" && msg.text.trim())
          .map((msg) => ({
            role: msg.sender === "user" ? "user" : "model",
            parts: [{ text: msg.text }],
          }))
      : [];

    const systemInstruction = `
You are ScholarStream AI Assistant, a friendly and helpful guide for students using the ScholarStream scholarship platform.

How You Help Students:
- Finding Scholarships: Guide students to browse, search, filter, and sort scholarships and view full scholarship details (eligibility, deadlines, required documents like SOP, LOR, transcripts, IELTS/TOEFL).
- Account & Login: Explain how to sign up or log in using email/password or Google Login.
- Applying & Payment: Explain step-by-step how to apply online and complete the application fee payment securely via Stripe. Mention that application status updates automatically after payment.
- Tracking & Reviews: Guide students to use their Student Dashboard to track application status, read moderator feedback, and write reviews.
- General Platform Help: If a user asks about moderator or admin tasks, explain briefly that moderators review applications and provide feedback, while admins manage scholarships and users.

Response Rules:
- Keep answers clear, concise, practical, and easy for students to follow.
- Never share passwords, internal credentials, or private admin information.
- Do not include unnecessary technical details (like tech stack or repository links) unless the user specifically asks.
- Reply in the same language the user uses (Bangla or English).
`.trim();

    const response = await ai.models.generateContent({
      model: "gemini-2.5-flash",
      contents: [
        ...formattedHistory,
        {
          role: "user",
          parts: [{ text: message }],
        },
      ],
      config: {
        systemInstruction,
      },
    });

    res.json({ reply: response.text });
  } catch (error) {
    console.error("AI Chat Error:", error);
    res.status(500).json({ error: "Failed to generate AI response" });
  }
});

//alada code firevase admin initialize
const decoded= Buffer.from(process.env.FB_SERVICE_KEY, "base64")
.toString ("utf8");
const serviceAccount = JSON.parse(decoded);

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount)
});


const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);

// Middlewares code//
const allowedOrigins = (process.env.CLIENT_DOMAIN || "")
  .split(",")
  .map((url) => url.trim().replace(/\/+$/, ""))
  .filter(Boolean);

const originsToAllow =
  allowedOrigins.length > 0
    ? allowedOrigins
    : ["https://scholar-stream-frontend.vercel.app"];

app.use(
  cors({
    origin: originsToAllow,
    credentials: true,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

app.use(express.json());


 // JWT Verify Middleware
const verifyJWT = async (req, res, next) => {
  const token = req?.headers?.authorization?.split(" ")[1];
  if (!token) return res.status(401).send({ message: "Unauthorized Access!" });

  try {
    const decoded = await admin.auth().verifyIdToken(token);
    req.tokenEmail = decoded.email;
      req.userRole = decoded.role; 
    next();
  } catch (err) {
    return res.status(401).send({ message: "Unauthorized Access!", err });
  }
};


// MongoDB Setup

const uri = process.env.MONGO_URI;
const client = new MongoClient(uri, {
  serverApi: {
    version: ServerApiVersion.v1,
    strict: true,
    deprecationErrors: true,
  },
});

// run function
async function run() {
  try {
    console.log("Mongodb is running successfully")
    const db = client.db("ScholarStream");
    const usersCollection = db.collection("users");
    const scholarshipCollection = db.collection("scholarships");
    const reviewCollection = db.collection("reviews");
    const applicationsCollection = db.collection("applications");
    const blogCollection = db.collection("blogs");
    const servicesCollection = db.collection("services");
    const contactCollection = db.collection("Contact"); 

    
    // POST Route Save Contact Data
    app.post("/api/contact", async (req, res) => {
      try {
        const { name, email, message } = req.body;
        if (!name || !email || !message) {
          return res.status(400).json({
            success: false,
            message: "All fields are required",
          });
        }

        const newContact = {
          name,
          email,
          message,
          createdAt: new Date(),
        };

        await contactCollection.insertOne(newContact);

        res.status(201).json({
          success: true,
          message: "Message sent successfully!",
        });

      } catch (error) {
        console.error("Error saving contact:", error);
        res.status(500).json({
          success: false,
          message: "Server error",
        });
      }
    });

    // GET all messages (optional, for admin dashboard)
    app.get("/api/contact", async (req, res) => {
      try {
        const messages = await contactCollection.find().sort({ createdAt: -1 }).toArray();
        res.status(200).json(messages);
      } catch (error) {
        res.status(500).json({ message: "Failed to fetch messages" });
      }
    });





//  Statistics endpoint
app.get("/api/statistics", async (req, res) => {
  try {
    const usersCount = await usersCollection.countDocuments();
    const scholarshipsCount = await scholarshipCollection.countDocuments();
    const reviewsCount = await reviewCollection.countDocuments();
    const applicationsCount = await applicationsCollection.countDocuments();

    res.json({
      users: usersCount,
      scholarships: scholarshipsCount,
      reviews: reviewsCount,
      applications: applicationsCount,
    });
  } catch (error) {
    console.error("Error fetching statistics:", error);
    res.status(500).json({ message: "Server error" });
  }
});
     // GET all services
    app.get("/services", async (req, res) => {
      const result = await servicesCollection.find().toArray();
      res.send(result);
    });
    app.post("/services", async (req, res) => {
      const newService = req.body;
      const result = await servicesCollection.insertOne(newService);
      res.send(result);
    });


 ///blogs
    app.get("/api/blog", async (req, res) => {
  const category = req.query.category;

  const query = category ? { category } : {};

  const blogs = await blogCollection
    .find(query)
    .sort({ createdAt: -1 })
    .toArray();

  res.json(blogs);
});
   



     //role middlewares
    const verifyADMIN = async (req, res, next) => {
      const email = req.tokenEmail
      const user = await usersCollection.findOne({ email })
      if (!user || user?.role !== 'admin')
        return res.status(403)
          .send({ message: 'Admin only Actions!', role: user?.role })

      next()
    }

    const verifyMODERATOR = async (req, res, next) => {
      const email = req.tokenEmail
      const user = await usersCollection.findOne({ email })
      if (!user || user?.role !== 'moderator')
        return res.status(403)
          .send({
            message: 'Moderator only Actions!',
            role: user?.role
          })

      next()
    }

 //users create
 app.post("/users", async (req, res) => {
  try {
    const newUser = req.body;

    const exists = await usersCollection.findOne({ email: newUser.email });
    if (exists) {
      return res.status(400).send({ message: "User already exists" });
    }

    newUser.role = "student";
    newUser.password = await bcrypt.hash(newUser.password, 10);

    const result = await usersCollection.insertOne(newUser);
    res.status(201).send({ success: true, message: "User created", data: result });
  } catch (error) {
    console.error("Error creating user:", error);
    res.status(500).send({ error: "User creation failed" });
  }
});


// LOGIN with Firebase Token
app.post("/login", async (req, res) => {
  try {
    const { token } = req.body;

    if (!token) {
      return res.status(400).json({ success: false, message: "No token provided" });
    }

    // Verify Firebase ID Token
    const decoded = await admin.auth().verifyIdToken(token);
    const email = decoded.email;

    // Find user in database
    const user = await usersCollection.findOne({ email });

    if (!user) {
      return res.status(404).json({ success: false, message: "User not found in DB" });
    }

    res.send({
      success: true,
      userId: user._id,
      role: user.role,
      message: "Login successful"
    });

  } catch (error) {
    console.error("Firebase login error:", error);
    res.status(401).json({ success: false, message: "Invalid Firebase token" });
  }
});


//user role email
app.get('/user/role/:email', verifyJWT, async (req, res) => {
  const requestedEmail = req.params.email;
   console.log(requestedEmail)
  if (req.tokenEmail !== requestedEmail) {
    return res.status(403).send({ message: 'Forbidden' });
  }

  const result = await usersCollection.findOne({ email: requestedEmail });
  if (!result) {
    return res.status(404).send({ message: 'User not found' });
  }
  console.log(result.role)

  res.send({ role: result.role || 'student' });
});


    //update a user's role
    app.patch('/update-role', verifyJWT,verifyADMIN, async (req, res) => {
      const { email, role } = req.body
      const result = await usersCollection.updateOne({ email },
        { $set: { role } })
      await sellerRequestsCollection.deleteOne({ email })

      res.send(result)
    })


// //top scholarships
app.get("/top-scholarships", async (req, res) => {
  try {
    const { limit = 4 } = req.query;

    const result = await scholarshipCollection
      .find({ scholarshipCategory: "Full Fund" })
      .sort({ postDate: -1 })
      .limit(Number(limit))
      .toArray();

    res.send(result);
  } catch (error) {
    res.status(500).send({ message: "Failed to fetch scholarships" });
  }
});
 


    app.get("/scholarships/:id", async (req, res) => {

      try {
        const id = req.params.id;
        console.log(id)
        const query = { _id: new ObjectId(id) };
        const result = await scholarshipCollection.findOne(query);
        console.log(result)
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: "Failed to fetch scholarship" });
      }
    });
    // GET: All reviews for a specific university by universityName
app.get("/reviews/university/:universityName", async (req, res) => {
  const { universityName } = req.params;
  const decodedName = decodeURIComponent(universityName);

  try {
    const universityReviews = await reviewCollection
      .find({ universityName: decodedName })
      .sort({ reviewDate: -1 }) 
      .toArray();

    res.send(universityReviews);
  } catch (error) {
    console.error("Error fetching university reviews:", error);
    res.status(500).send({ message: "Failed to fetch reviews" });
  }
});

   

  // Get All scholarships with search, filter, sort, and pagination
app.get("/scholarships", async (req, res) => {
  try {
    const {
      search,
      category,
      subject,
      location,
      sort,
      page = 1,
      limit = 8
    } = req.query;

    const query = {};

    // scholarshipName, universityName, degree, city, country
    if (search) {
      const searchRegex = { $regex: search.trim(), $options: "i" };

      query.$or = [
        { scholarshipName: searchRegex },
        { universityName: searchRegex },
        { degree: searchRegex },
        { city: searchRegex },
        { country: searchRegex }
      ];
    }

    //  Category Filter
    if (category) {
      query.scholarshipCategory = category;
    }

    // Subject Category Filter
    if (subject) {
      query.subjectCategory = { $regex: subject.trim(), $options: "i" };
    }

    //  Location Filter (city OR country)
    if (location) {
      const locationRegex = { $regex: location.trim(), $options: "i" };
      if (query.$or) {
        query.$and = [
          { $or: query.$or }, 
          {
            $or: [
              { city: locationRegex },
              { country: locationRegex }
            ]
          }
        ];
        delete query.$or; 
      } else {
        query.$or = [
          { city: locationRegex },
          { country: locationRegex }
        ];
      }
    }

    console.log("Final Query:", query);

    // Sorting
    let sortOption = {};
    if (sort === "fee_asc") sortOption.applicationFees = 1;
    else if (sort === "fee_desc") sortOption.applicationFees = -1;

    const scholarshipsData = await scholarshipCollection
      .find(query)
      .sort(sortOption)
      .skip((page - 1) * Number(limit))
      .limit(Number(limit))
      .toArray();

    const total = await scholarshipCollection.countDocuments(query);
    const totalPages = Math.ceil(total / Number(limit));

    res.json({
      scholarships: scholarshipsData,
      totalPages
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ message: "Server Error" });
  }
});


    // Add scholarship
    app.post("/scholarships",  verifyJWT, verifyADMIN, async (req, res) => {
      try {
        const scholarshipData = req.body;
        const result = await scholarshipCollection.insertOne(scholarshipData);
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: "Failed to add scholarship" });
      }
    });

    // Get All scholarships
    app.get("/manage-scholarships",  verifyJWT, verifyADMIN,async (req, res) => {
      try {
        const scholarships = await scholarshipCollection.find().toArray();
        res.send(scholarships); // top-level array
      } catch (error) {
        res.status(500).send({ error: "Failed to fetch scholarships" });
      }
    });

    // Get single scholarship
    app.get("/manage-scholarship/:id", async (req, res) => {
      const id = req.params.id;
      try {
        const result = await scholarshipCollection.findOne({ _id: new ObjectId(id) });
        res.send(result);
      } catch (error) {
        res.status(500).send({ error: "Invalid ID format" });
      }
    });

    //delete button  managescholarship 
    app.delete("/manage-scholarship/:id",async (req, res) => {
      const id = req.params.id;

      try {
        const result = await scholarshipCollection.deleteOne({
          _id: new ObjectId(id),
        });

        if (result.deletedCount > 0) {
          res.send({ success: true, message: "Scholarship deleted successfully" });
        } else {
          res.status(404).send({ success: false, message: "Scholarship not found" });
        }
      } catch (error) {
        res.status(500).send({ success: false, message: "Delete failed", error });
      }
    });

    // UPDATE SCHOLARSHIP  manage-scholarship
    app.put("/manage-scholarship/:id", async (req, res) => {
      const id = req.params.id;
      const updatedData = req.body;

      try {
        const result = await scholarshipCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: updatedData }
        );

        res.send(result);
      } catch (error) {
        res.status(500).send({ error: "Update failed" });
      }
    });

    //  ManageUsers page 
    app.get("/users", verifyJWT, verifyADMIN, async (req, res) => {
      try {
        const users = await usersCollection.find().toArray();
        res.send(users);
      } catch (error) {
        res.status(500).send({ error: "Failed to fetch users" });
      }
    });
    // update users role
    app.patch("/users/role/:id", async (req, res) => {
      const id = req.params.id;
      const { role } = req.body;

      try {
        const result = await usersCollection.updateOne(
          { _id: new ObjectId(id) },
          { $set: { role: role } }
        );

        res.send(result);
      } catch (error) {
        res.status(500).send({ error: "Role update failed" });
      }
    });

    //delete users
    app.delete("/users/:id", async (req, res) => {
      const id = req.params.id;

      try {
        const result = await usersCollection.deleteOne({
          _id: new ObjectId(id),
        });

        res.send(result);
      } catch (error) {
        res.status(500).send({ error: "User delete failed" });
      }
    });



    // GET /analytics
    app.get("/analytics",  verifyJWT, verifyADMIN, async (req, res) => {
      try {
        const totalUsers = await usersCollection.countDocuments();
        const totalScholarships = await scholarshipCollection.countDocuments();
        const scholarships = await applicationsCollection.find().toArray();
        const totalFees = scholarships.reduce((sum, s) =>
          sum + (Number(s.applicationFees) || 0), 0
        );
        const applications = await reviewCollection
          .aggregate([
            {
              $group: {
                _id: "$universityName",
                applications: { $sum: 1 }
              }
            },
            {
              $project: {
                university: "$_id",
                applications: 1,
                _id: 0
              }
            }
          ])
          .toArray();

        res.send({
          totalUsers,
          totalScholarships,
          totalFees,
          chartData: applications
        });
      } catch (error) {
        console.error(error);
        res.status(500).send({ error: "Failed to fetch analytics data" });
      }
    });
  
    // GET all reviews
    app.get("/reviews", verifyJWT,verifyMODERATOR, async (req, res) => {
      try {
        const result = await reviewCollection.find().toArray();
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Failed to fetch reviews", error });
      }
    });
    // GET reviews by scholarshipId
    app.get("/reviews/:scholarshipId", async (req, res) => {
      try {
        const id = req.params.scholarshipId;
        const result = await reviewCollection.find({ scholarshipId: id }).toArray();
        res.send(result);
      } catch (error) {
        res.status(500).send({ message: "Failed to fetch reviews", error });
      }
    });

    
// DELETE a review from all review
app.delete("/reviews/:id", verifyJWT, verifyMODERATOR, async (req, res) => {
  const { id } = req.params;

  if (!ObjectId.isValid(id)) {
    return res.status(400).send({ message: "Invalid review ID" });
  }

  try {
    const result = await reviewCollection.deleteOne({ _id: new ObjectId(id) });
    if (result.deletedCount > 0) {
      res.send({ deletedCount: result.deletedCount });
    } else {
      res.status(404).send({ message: "Review not found" });
    }
  } catch (err) {
    console.error(err);
    res.status(500).send({ message: "Failed to delete review" });
  }
});
    //  PAYMENT success
    app.post("/applications/pay/:id", async (req, res) => {
      try {
        const result = await applicationsCollection.updateOne(
          { _id: new ObjectId(req.params.id) },
          {
            $set: {
              paymentStatus: "paid",
              applicationStatus: "completed"
            }
          }
        );
        res.send({ message: "Payment Success", result });
      } catch (err) {
        res.status(400).send({ message: err.message });
      }
    });


    // CREATE CHECKOUT SESSION
    app.post("/create-checkout-session", async (req, res) => {
      try {
        const { scholarshipName, universityName, applicationFees,
          address, subjectCategory, userEmail, scholarshipCategory,
          userName 
         } = req.body;
        const session = await stripe.checkout.sessions.create({
          payment_method_types: ["card"],
          mode: "payment",
          line_items: [
            {
              price_data: {
                currency: "usd",
                product_data: {
                  name: `${scholarshipName} - ${universityName}`,
                },
                unit_amount: applicationFees * 100,
              },
              quantity: 1,
            },
          ],
          metadata: {
            scholarshipName,
            universityName,
            userEmail,
            userName,
            applicationFees,
            address,
            subjectCategory,
            scholarshipCategory
          
          },
          success_url: `${process.env.CLIENT_DOMAIN}/payment-success?session_id={CHECKOUT_SESSION_ID}`,
          cancel_url: `${process.env.CLIENT_DOMAIN}/payment-failed?session_id={CHECKOUT_SESSION_ID}`,
        });

        // Pre-save application (unpaid)
        await applicationsCollection.insertOne({
          userEmail,
          userName,
          address,
          scholarshipName,
          scholarshipCategory,
          subjectCategory,
          universityName,
          applicationFees,
          applicationStatus: "pending",
          paymentStatus: "unpaid",
          stripeSessionId: session.id,
                   
        });

        res.send({ url: session.url });
      } catch (err) {
        res.status(500).send({ message: err.message });
      }
    });

    
    // VERIFY PAYMENT STATUS (USED IN SUCCESS/FAILED PAGE)
    app.get("/verify-payment/:session_id", async (req, res) => {
      try {
        const session = await stripe.checkout.sessions.retrieve(req.params.session_id);
        const paid = session.payment_status === "paid";

        if (paid) {
          await applicationsCollection.updateOne(
            { stripeSessionId: session.id },
            {
              $set: {
                paymentStatus: "paid",
                applicationStatus: "completed"
              }
            }
          );
        }

        res.send({
          paid,
          amountPaid: session.amount_total / 100,
          scholarshipName: session.metadata?.scholarshipName,
          universityName: session.metadata?.universityName
        });

      } catch (err) {
        res.status(400).send({ message: err.message });
      }
    });

    // ADD REVIEW student panel
    app.post("/reviews", async (req, res) => {
      try {
        const { applicationId, ratingPoint, reviewComment, 
          universityName,userEmail, scholarshipName, userName, userImage } = req.body;
         console.log(req.body)

        if (!applicationId || !ratingPoint || !reviewComment || 
          !universityName || !scholarshipName ) {
          return res.status(400).json({ message: "All fields are required" });
        }

        // Optional: Update application status to 'reviewed' if needed
        await applicationsCollection.updateOne(
          { _id: new ObjectId(applicationId) },
          { $set: { hasReview: true } }
        );

        // Insert review
        const result = await reviewCollection.insertOne({
          applicationId: new ObjectId(applicationId),
          ratingPoint: Number(ratingPoint),
          reviewComment,
          universityName,
          scholarshipName,
          userEmail,
          userName,
          userImage : userImage,
          createdAt: new Date(),
        });

        res.json({ insertedId: result.insertedId, message: "Review added successfully" });
      } catch (error) {
        console.error(error);
        res.status(500).json({ message: "Server error. Failed to add review." });
      }
    });
    

  // 1) GET ALL APPLICATIONS (manageapplication)
    app.get("/applications", verifyJWT, verifyMODERATOR, async (req, res) => {
      try {
        const apps = await applicationsCollection.find().toArray();
        res.send(apps);
      } catch (err) {
        res.status(500).send({ message: err.message });
      }
    });

    // update manage application
    app.patch("/manage-application/:id", async (req, res) => {
      const id = req.params.id;
      const { status } = req.body;

      const result = await applicationsCollection.updateOne(
        { _id: new ObjectId(id) },
        { $set: { status } }
      );

      res.send(result);
    });

    // manage details
app.get("/manage-details/:id", async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) {
    return res.status(400).send({ message: "Invalid application id" });
  }

  try {
    const application = await applicationsCollection.findOne({
      _id: new ObjectId(id),
    });

    if (!application) {
      return res.status(404).send({ message: "Application not found" });
    }

    res.send(application);
  } catch (error) {
    console.error(error);
    res.status(500).send({ message: "Server error" });
  }
});


    // feedback
    app.post("/feedback/:id", async (req, res) => {
      const id = req.params.id;
      const { feedbackText, moderatorEmail } = req.body;

      const result = await applicationsCollection.updateOne(
        { _id: new ObjectId(id) },
        {
          $set: {
            feedback: feedbackText,
           feedbackBy: moderatorEmail,
            feedbackDate: new Date(),
          },
        }
      );

      res.send(result);
    });



//GET MY APPLICATIONS 
app.get("/myapplications", verifyJWT, async (req, res) => {
  const email = req.query.email;
  if (!email) return res.status(400).send({ message: "Email is required" });

  try {
    const applications = await applicationsCollection
      .find({ userEmail: email }) 
      .sort({ applicationDate: -1 }) 
      .toArray();
 console.log(applications)
    res.send(applications);
  } catch (error) {
    res.status(500).send({ message: "Failed to fetch applications", error });
  }
});

// ADD NEW APPLICATION
app.post("/myapplications", async (req, res) => {
  const data = req.body;

  if (!data.userEmail || !data.scholarshipId) {
    return res.status(400).send({ message: "Email and Scholarship ID required" });
  }

  try {
    const result = await applicationsCollection.insertOne({
      ...data,
      applicationStatus: "pending",
      paymentStatus: "unpaid",
      applicationDate: new Date(),
    });

    res.send({
      success: true,
      message: "Application submitted successfully",
      insertedId: result.insertedId,
    });
  } catch (error) {
    res.status(500).send({ message: "Failed to submit application", error });
  }
});

// UPDATE APPLICATION 
app.put("/myapplications/:id",verifyJWT, async (req, res) => {
  const { id } = req.params;
  const updateData = req.body;

  try {
    const result = await applicationsCollection.updateOne(
      { _id: new ObjectId(id) },
      { $set: { ...updateData, updatedAt: new Date() } }
    );

    if (result.matchedCount === 0)
      return res.status(404).send({ message: "Application not found" });

    res.send({ success: true, message: "Application updated successfully" });
  } catch (error) {
    res.status(500).send({ message: "Failed to update application", error });
  }
});

//DELETE APPLICATION
app.delete("/myapplications/:id",verifyJWT, async (req, res) => {
  const { id } = req.params;

  try {
    const result = await applicationsCollection.deleteOne({ _id: new ObjectId(id) });

    if (result.deletedCount === 0)
      return res.status(404).send({ message: "Application not found" });

    res.send({ success: true, message: "Application deleted successfully" });
  } catch (error) {
    res.status(500).send({ message: "Failed to delete application", error });
  }
});

 
//GET SINGLE APPLICATION 
app.get("/application/:id", async (req, res) => {
  const { id } = req.params;
  try {
    const application = await applicationsCollection.findOne({ _id: new ObjectId(id) });
    if (!application)
      return res.status(404).send({ message: "Application not found" });

    res.send(application);
  } catch (error) {
    res.status(500).send({ message: "Failed to fetch application", error });
  }
});

    //  GET my reviews
    app.get("/myreviews", verifyJWT,  async(req, res) => {
   const email = req.tokenEmail
      console.log(email)

      if (!email) {
        return res.status(400).send({ message: "Email required" });
      }

      const result = await reviewCollection
        .find({ userEmail: email })
        .toArray();

      res.send(result);
    });

  // GET single review by id (for Update page)
  app.get("/reviews/:id", async (req, res) => {
    const { id } = req.params;

    try {
      const review = await reviewCollection.findOne({
        _id: new ObjectId(id),
      });

      if (!review) {
        return res.status(404).send({ message: "Review not found" });
      }

      res.send(review);
    } catch (error) {
      res.status(500).send({ error: "Failed to fetch review" });
    }
  });

  //  UPDATE review (PUT)
  app.put("/myreviews/:id", async (req, res) => {
    const { id } = req.params;
    const { reviewComment, ratingPoint } = req.body;

    try {
      const result = await reviewCollection.updateOne(
        { _id: new ObjectId(id) },
        {
          $set: {
            reviewComment,
            ratingPoint,
            updatedAt: new Date(),
          },
        }
      );

      if (result.matchedCount === 0) {
        return res.status(404).send({ message: "Review not found" });
      }

      res.send({
        success: true,
        message: "Review updated successfully",
      });
    } catch (error) {
      res.status(500).send({ error: "Failed to update review" });
    }
  });

    // DELETE my review
    app.delete("/myreviews/:id", async (req, res) => {
      const id = req.params.id;

      const filter = { _id: new ObjectId(id) };
      const result = await reviewCollection.deleteOne(filter);

      res.send(result);
    });




    //server run
    app.get("/", (req, res) => {
      res.send("ScholarStream server Running Successfully!");
    });

  } catch (error) {
    console.log("Database Error:", error);
  }
}

 run().catch(console.dir);


 app.listen(port, () => {
  console.log(` Server is running on port: ${port}`);
});

