#ifndef COCOS2D_GEOMETRY
#define COCOS2D_GEOMETRY

typedef unsigned char GLubyte;

namespace cocos2d
{
	// CCGeometry
	class CCPoint
	{
	public:
		float x;
		float y;

		CCPoint()
			: x(.0f), y(.0f)
		{}

		CCPoint(const CCPoint& p)
			: x(p.x), y(p.y)
		{};

		CCPoint(float x, float y)
			: x(x), y(y)
		{};
	};

	class CCSize
	{
	public:
		float width;
		float height;

		inline CCSize() : width(0), height(0) {}
		inline CCSize(float width, float height) : width(width), height(height) {}
		inline CCSize(const CCSize& other) : width(other.width), height(other.height) {}
	};

	class CCRect
	{
	public:
		CCPoint origin;
		CCSize  size;

		inline CCRect() {
			setRect(0.0f, 0.0f, 0.0f, 0.0f);
		}
		inline CCRect(float x, float y, float width, float height) {
			setRect(x, y, width, height);
		}
		inline CCRect(CCPoint const& a, CCPoint const& b) {
			setRect(a.x, a.y, b.x, b.y);
		}
		inline CCRect(const CCRect& other) {
			setRect(other.origin.x, other.origin.y, other.size.width, other.size.height);
		}
		inline void setRect(float x, float y, float width, float height) {
			origin.x = x;
			origin.y = y;
			size.width = width;
			size.height = height;
		}
	};

	#define CCPointMake(x, y) cocos2d::CCPoint((float)(x), (float)(y))
	#define CCSizeMake(width, height) cocos2d::CCSize((float)(width), (float)(height))
	#define CCRectMake(x, y, width, height) cocos2d::CCRect((float)(x), (float)(y), (float)(width), (float)(height))

	#define CCPointZero CCPointMake(0,0)
	#define CCSizeZero CCSizeMake(0,0)
	#define CCRectZero CCRectMake(0,0,0,0)
}

#endif
