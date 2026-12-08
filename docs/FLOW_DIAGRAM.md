# WhatsApp to PostBank Data Flow

## 🚀 Complete System Flow

### Step 1: WhatsApp Message Reception & Alerting
```
📱 WhatsApp Group / Personal Chat Message
    ↓
☁️ WaSenderAPI Cloud (https://wasenderapi.com)
    ├─► [Optional ngrok HTTPS tunnel] → POST /webhook/wasender
    │       ↓
    │   📡 WebhookHandler (src/services/wasender/webhookHandler.js)
    │       ├── Message events → GroupMessageMonitor → DatabaseService
    │       └── Session / QR / Auth events → WasenderAlertMonitor → AlertOps Telegram
    └─► 60s Health Poll → WasenderAlertMonitor → AlertingService (service: "matrix")
```

### Step 2: Message Processing & Normalization
```
📝 GroupMessageMonitor (src/services/wasender/groupMessageMonitor.js)
    ├── processMessage()
    │   ├── Deduplicate by message ID
    │   ├── Accept @g.us groups (+ personal @s.whatsapp.net / @lid if CAPTURE_PERSONAL_MESSAGES=true)
    │   ├── Normalize flattened messageBody / Baileys message content & attachments
    │   └── Apply MessageFilterService (unless MESSAGE_FILTER_ENABLED=false)
    │
    └── DatabaseService.saveGroupMessage() → PostBank / CommonAttachment / PostUser
        └── Emit Socket.IO 'new-message' to Group Streams UI
```

### Step 3: Database Models
```
📁 models/
    ├── PostBank.js
    │   ├── 25+ fields for post data
    │   ├── WhatsApp specific fields
    │   └── Analysis fields
    │
    ├── CommonAttachment.js  
    │   ├── Links to PostBank via post_bank_id
    │   ├── All attachment types
    │   ├── File paths and metadata
    │   └── Processing status
    │
    └── index.js
        ├── Initialize models
        ├── Set up associations
        └── Export models object
```

### Step 4: Database Operations
```
🗄️ databaseService.js
    ├── connect()
    │   ├── Initialize Sequelize
    │   ├── Load models
    │   └── Sync database
    │
    ├── Models available:
    │   ├── this.models.PostBank
    │   └── this.models.CommonAttachment
    │
    └── Query methods:
        ├── getAllMessages() → PostBank.findAll()
        ├── getMessagesByGroup() → PostBank.findAll()
        └── getAllGroups() → PostBank aggregate
```

### Step 5: Data Storage Process
```
💾 Storage Flow:
    1. Create PostBank record
       ├── PostBank.create(postBankData)
       └── Returns: { id: 123, ...postData }
    
    2. Create Attachment records (if any)
       ├── CommonAttachment.bulkCreate(attachmentData)
       └── Links via post_bank_id: 123
    
    3. Association automatically available:
       ├── PostBank.findAll({ include: 'attachments' })
       └── Returns posts with related attachments
```

## 🔗 **Model Relationships**

```
PostBank (1) ←→ (Many) CommonAttachment
    │                      │
    ├── id                 ├── post_bank_id (FK)
    ├── post_snippet       ├── attachment_type
    ├── author_name        ├── image_attachment_path
    ├── group_id           ├── video_attachment_path
    └── analysisStatus     └── processing_status
```

## 📊 **API Flow**

```
🌐 API Endpoints:
    GET /api/messages
        ↓
    api.js → dbService.getAllMessages()
        ↓
    PostBank.findAll({ include: 'attachments' })
        ↓
    Returns: Posts with attachments
```

## 🧪 **Testing Flow**

```
🔬 test-migration.js
    ├── Connect to database
    ├── Test PostBank creation
    ├── Test CommonAttachment creation
    ├── Test data retrieval with associations
    └── Cleanup test data
```

## 🚨 **Error Handling**

```
❌ Error Points:
    ├── Database connection failure
    ├── Model validation errors
    ├── Association setup issues
    ├── Data format mismatches
    └── Foreign key constraint violations
```

## 📈 **Benefits of This Flow**

1. **Standardized Data**: All WhatsApp messages follow PostBank schema
2. **Attachment Separation**: Clean separation of content and attachments
3. **Scalability**: Easy to add new attachment types
4. **Analysis Ready**: analysisStatus field for future processing
5. **Relationship Integrity**: Foreign key constraints ensure data consistency
6. **Query Flexibility**: Can query posts with/without attachments easily

## 🔧 **Configuration Points**

- **Database**: MySQL with Sequelize ORM
- **Models**: Defined in separate files for maintainability
- **Associations**: One-to-many relationship (PostBank → CommonAttachment)
- **Timestamps**: Automatic createdAt/updatedAt tracking
- **Validation**: Built-in Sequelize validation rules